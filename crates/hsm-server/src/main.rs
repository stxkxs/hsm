#![deny(unsafe_code)]
//! HSM Server
//!
//! Production-grade Hardware Security Module server for Kubernetes.
//!
//! This binary provides:
//! - REST API for key management and cryptographic operations
//! - Web console for browsers, if `--console-dir` names its folder
//! - Prometheus metrics: operations, errors, keys and sessions
//! - Health and readiness probes with subsystem checks
//! - Optional TLS for REST API
//!
//! # Usage
//!
//! Every setting is an option or an environment variable. `hsm-server --help` lists them. There is
//! no configuration file. The server doesn't start if a variable asks for something that it can't
//! do, such as `HSM_FIPS_MODE=true`.
//!
//! ```bash
//! # Start with default configuration
//! hsm-server
//!
//! # Start with environment variables
//! HSM_REST_PORT=8443 HSM_METRICS_PORT=9090 hsm-server
//!
//! # Start with TLS. The clients in the list sign in with certificates of the CA
//! hsm-server --tls-cert server.crt --tls-key server.key --tls-ca client-ca.crt \
//!     --clients-file clients.toml
//! ```

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use clap::Parser;
use hsm_metrics::{Inventory, KeyCount, MetricsCollector};
use prometheus::TextEncoder;
use secrecy::SecretSlice;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::signal;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tracing::{error, info, warn, Level};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use hsm_audit::{AsyncAuditConfig, AsyncAuditLogger, StorageConfig as AuditStorageConfig};
use hsm_auth::{ClientCertificate, ClientList, SessionManager};
use hsm_backup::{recover_master_key, SerializableShare};
use hsm_crypto_engine::kdf::hkdf;
use hsm_key_manager::{DefaultKeyManager, KeyFilter, KeyManager};
use hsm_rest_api::{middleware::AppState, Console};
use hsm_storage::{EncryptedFileStorage, MasterKey, StorageBackend};

/// Sets the key of the audit checkpoint apart from other keys that are derived
/// from the master key. With another label, the server refuses existing logs.
const AUDIT_KEY_LABEL: &[u8] = b"hsm-audit-checkpoint-key-v1";

/// How often the server forgets expired sessions. Until then, the audit log can say whose
/// session a request names.
const SESSION_CLEANUP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Shared state for the metrics/health server
#[derive(Clone)]
struct ServerState {
    metrics: MetricsCollector,
    session_manager: Arc<SessionManager>,
    key_manager: Arc<DefaultKeyManager>,
}

/// HSM Server command-line arguments
#[derive(Parser, Debug)]
#[command(name = "hsm-server")]
#[command(author, version, about = "Hardware Security Module Server", long_about = None)]
struct Args {
    /// REST API port
    #[arg(long, env = "HSM_REST_PORT", default_value = "8443")]
    rest_port: u16,

    /// Metrics port
    #[arg(long, env = "HSM_METRICS_PORT", default_value = "9090")]
    metrics_port: u16,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, env = "HSM_LOG_LEVEL", default_value = "info")]
    log_level: String,

    /// Enable JSON logging
    #[arg(long, env = "HSM_JSON_LOGS")]
    json_logs: bool,

    /// TLS certificate path (enables TLS for REST API)
    #[arg(long, env = "HSM_TLS_CERT")]
    tls_cert: Option<String>,

    /// TLS private key path (required when --tls-cert is set)
    #[arg(long, env = "HSM_TLS_KEY")]
    tls_key: Option<String>,

    /// TLS CA certificate for client authentication (enables mTLS)
    #[arg(long, env = "HSM_TLS_CA")]
    tls_ca: Option<String>,

    /// List of the clients that may sign in with a certificate (TOML).
    ///
    /// Each client has an entry with the common name in its certificate, its namespace and
    /// its roles (admin, operator, user, auditor). Without an entry, a client can't sign
    /// in. The server reads the list when it starts. Needs `--tls-ca`.
    #[arg(long, env = "HSM_CLIENTS_FILE")]
    clients_file: Option<String>,

    /// Directory with the web console: the files that `npm run build` makes in `ui/out`.
    ///
    /// The server delivers it at `/console`. People sign in there with the client certificate
    /// of their browser. Without this directory, there is no console.
    #[arg(long, env = "HSM_CONSOLE_DIR")]
    console_dir: Option<PathBuf>,

    /// Allow running WITHOUT TLS and/or WITHOUT mTLS client authentication.
    ///
    /// By default the server refuses to start unless it has a server certificate
    /// (`--tls-cert`/`--tls-key`) AND a client-auth CA (`--tls-ca`), so the crypto
    /// API is never exposed without authenticated clients. This flag disables that
    /// safety check for LOCAL DEVELOPMENT ONLY — never set it in production.
    #[arg(long, env = "HSM_ALLOW_INSECURE_TRANSPORT", default_value = "false")]
    allow_insecure_transport: bool,

    /// Session timeout in seconds
    #[arg(long, env = "HSM_SESSION_TIMEOUT", default_value = "3600")]
    session_timeout: i64,

    /// Directory for tamper-evident audit logs.
    ///
    /// With `HSM_DATA_DIR`, the log is protected by a key that is derived from the
    /// master key. The server then refuses a log that was written without it.
    #[arg(long, env = "HSM_AUDIT_DIR", default_value = "/data/hsm/audit")]
    audit_dir: String,

    /// Directory for encrypted, persistent key storage.
    ///
    /// When set, generated/imported keys are encrypted at rest under the master
    /// key (see `HSM_MASTER_KEY`) and reloaded on startup, so keys survive pod
    /// restarts. When unset the key store is in-memory only and keys are lost on
    /// restart — acceptable for local development, never for production.
    #[arg(long, env = "HSM_DATA_DIR")]
    data_dir: Option<String>,

    /// Path to a file containing the hex-encoded storage master key.
    ///
    /// Preferred over `HSM_MASTER_KEY`: mounting the key as a file (e.g. a
    /// KMS-backed projected secret) keeps it out of the process environment.
    #[arg(long, env = "HSM_MASTER_KEY_FILE")]
    master_key_file: Option<String>,

    /// Directory of Shamir secret-sharing shares from which to reconstruct the
    /// storage master key (K-of-N).
    ///
    /// Most secure source: the full master key never exists at rest — only the
    /// shares, which can be distributed across separate secrets/custodians. Each
    /// file is one JSON share as produced by `hsm_backup::split_master_key`.
    #[arg(long, env = "HSM_MASTER_KEY_SHARES_DIR")]
    master_key_shares_dir: Option<String>,

    /// Maximum number of concurrent connections accepted by the TLS listener.
    ///
    /// Connections beyond this limit wait for a permit before the TLS
    /// handshake begins, bounding the number of in-flight pre-auth handshakes
    /// and the file descriptors they consume. Matches the spec's
    /// `server.max_connections`.
    #[arg(long, env = "HSM_MAX_CONNECTIONS", default_value = "1000")]
    max_connections: usize,

    /// TLS handshake timeout in seconds.
    ///
    /// A connected peer that withholds or trickles its ClientHello (a
    /// slowloris-on-TLS attack) is dropped once this deadline elapses, freeing
    /// the task, the file descriptor, and the connection permit.
    #[arg(long, env = "HSM_TLS_HANDSHAKE_TIMEOUT", default_value = "10")]
    tls_handshake_timeout: u64,
}

/// Build the key manager, choosing persistent encrypted storage when a data
/// directory is configured and falling back to an in-memory store otherwise.
///
/// Persistence requires a stable 32-byte master key (hex-encoded in
/// `HSM_MASTER_KEY`) so previously written keys remain decryptable across
/// restarts; it is a hard error to configure `HSM_DATA_DIR` without it.
fn build_key_manager(args: &Args, master_key: Option<MasterKey>) -> Result<DefaultKeyManager> {
    let (Some(data_dir), Some(master_key)) = (args.data_dir.as_deref(), master_key) else {
        warn!(
            "HSM_DATA_DIR is not set: using an in-memory key store. Generated keys \
             will NOT survive a restart, and no key protects the audit log. Set \
             HSM_DATA_DIR (and HSM_MASTER_KEY) to enable encrypted persistent storage."
        );
        return Ok(DefaultKeyManager::new());
    };

    let storage = EncryptedFileStorage::new(PathBuf::from(data_dir), master_key)
        .context("failed to initialize encrypted key storage")?;
    let storage: Arc<Mutex<dyn StorageBackend>> = Arc::new(Mutex::new(storage));

    let manager = DefaultKeyManager::with_storage(storage);
    let loaded = manager
        .hydrate()
        .context("failed to load persisted keys from encrypted storage")?;
    info!(
        "Loaded {} persisted key(s) from encrypted storage at {}",
        loaded, data_dir
    );

    Ok(manager)
}

/// Load the storage master key from the most secure configured source.
///
/// Sources are tried in order of decreasing security:
/// 1. `HSM_MASTER_KEY_SHARES_DIR` — reconstruct the key from Shamir shares
///    (K-of-N). The full key never exists at rest; the shares can be held in
///    separate secrets/mounts/custodians.
/// 2. `HSM_MASTER_KEY_FILE` — read the hex-encoded key from a file, e.g. a
///    KMS-backed projected secret volume (keeps the key out of the environment).
/// 3. `HSM_MASTER_KEY` — hex-encoded key in the environment. Least secure (env
///    is readable via /proc, inherited by children, and often logged); a warning
///    is emitted.
fn load_master_key(args: &Args) -> Result<MasterKey> {
    if let Some(dir) = args.master_key_shares_dir.as_deref() {
        return reconstruct_master_key_from_shares(dir);
    }
    if let Some(path) = args.master_key_file.as_deref() {
        let hex = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read HSM_MASTER_KEY_FILE: {path}"))?;
        return master_key_from_hex(hex.trim());
    }
    if let Ok(hex) = std::env::var("HSM_MASTER_KEY") {
        warn!(
            "master key sourced from the HSM_MASTER_KEY environment variable; prefer \
             HSM_MASTER_KEY_FILE (a KMS-backed file mount) or HSM_MASTER_KEY_SHARES_DIR \
             (Shamir shares) so the key is not exposed in the process environment."
        );
        return master_key_from_hex(hex.trim());
    }
    anyhow::bail!(
        "HSM_DATA_DIR is set but no master key source is configured. Provide one of \
         HSM_MASTER_KEY_SHARES_DIR, HSM_MASTER_KEY_FILE, or HSM_MASTER_KEY."
    )
}

/// Parse a hex-encoded 32-byte master key.
fn master_key_from_hex(hex_str: &str) -> Result<MasterKey> {
    let bytes = hex::decode(hex_str).context("master key must be hex-encoded")?;
    MasterKey::from_bytes(bytes).map_err(|e| anyhow::anyhow!("invalid master key: {e}"))
}

/// Reconstruct the master key from Shamir secret-sharing shares.
///
/// Every regular file in `dir` is read as one JSON-serialized share (as produced
/// by `hsm_backup::split_master_key`). At least the threshold number of shares
/// must be present; the full key is reconstructed in memory and never persisted.
fn reconstruct_master_key_from_shares(dir: &str) -> Result<MasterKey> {
    let mut shares = Vec::new();
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("failed to read shares dir: {dir}"))?
    {
        let path = entry?.path();
        if path.is_file() {
            let data = std::fs::read(&path)
                .with_context(|| format!("failed to read share file: {path:?}"))?;
            let share: SerializableShare = serde_json::from_slice(&data)
                .with_context(|| format!("invalid Shamir share file: {path:?}"))?;
            shares.push(share);
        }
    }
    if shares.is_empty() {
        anyhow::bail!("no Shamir share files found in {dir}");
    }
    let recovered = recover_master_key(&shares)
        .map_err(|e| anyhow::anyhow!("failed to reconstruct master key from shares: {e}"))?;
    MasterKey::from_bytes(recovered.to_vec())
        .map_err(|e| anyhow::anyhow!("reconstructed master key is invalid: {e}"))
}

/// Derive the key that protects the audit log from the master key.
fn audit_checkpoint_key(master_key: &MasterKey) -> Result<SecretSlice<u8>> {
    let key = hkdf::derive_key(master_key.as_bytes(), &[], AUDIT_KEY_LABEL, 32)
        .context("failed to derive the key of the audit log")?;
    Ok(key.into())
}

/// Open the tamper-evident audit log. This fails if someone changed the log or
/// wrote it without the key.
fn open_audit_log(dir: &str, checkpoint_key: Option<SecretSlice<u8>>) -> Result<AsyncAuditLogger> {
    let log = AsyncAuditLogger::new(AsyncAuditConfig {
        storage: AuditStorageConfig {
            base_dir: dir.into(),
            ..Default::default()
        },
        checkpoint_key,
        ..Default::default()
    })
    .with_context(|| format!("Failed to open the audit log in {dir}"))?;
    info!(
        "The audit log in {dir} has {} entries",
        log.current_sequence()
    );
    Ok(log)
}

/// Enforce secure-by-default transport.
///
/// The crypto API must be served over TLS with mutual (client-certificate)
/// authentication. Unless `allow_insecure` is set (local development), this
/// returns an error when TLS or the client-auth CA is missing, so the server
/// refuses to start in an unauthenticated configuration rather than silently
/// exposing key operations to any client.
fn check_transport_security(
    tls_enabled: bool,
    has_client_ca: bool,
    allow_insecure: bool,
) -> Result<()> {
    if allow_insecure {
        return Ok(());
    }
    if !tls_enabled {
        anyhow::bail!(
            "refusing to start: TLS is required (set HSM_TLS_CERT and HSM_TLS_KEY). \
             For local development only, set HSM_ALLOW_INSECURE_TRANSPORT=true."
        );
    }
    if !has_client_ca {
        anyhow::bail!(
            "refusing to start: mTLS client authentication is required (set HSM_TLS_CA \
             to the client-auth CA certificate). For local development only, set \
             HSM_ALLOW_INSECURE_TRANSPORT=true."
        );
    }
    Ok(())
}

/// Read the list of the clients that may sign in with a certificate.
fn load_clients(args: &Args) -> Result<ClientList> {
    let Some(path) = args.clients_file.as_deref() else {
        warn!("HSM_CLIENTS_FILE is not set: no client can sign in with a certificate");
        return Ok(ClientList::default());
    };
    if args.tls_ca.is_none() {
        anyhow::bail!(
            "HSM_CLIENTS_FILE needs HSM_TLS_CA: without it, the server asks no client for a \
             certificate"
        );
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read HSM_CLIENTS_FILE: {path}"))?;
    let clients: ClientList = toml::from_str(&text)
        .with_context(|| format!("HSM_CLIENTS_FILE is not a valid list of clients: {path}"))?;
    if clients.is_empty() {
        warn!("No client can sign in with a certificate: {path} names none");
    } else {
        info!("{} client(s) can sign in with a certificate", clients.len());
    }
    Ok(clients)
}

/// Forget expired sessions from time to time. Otherwise, they would fill the memory.
async fn remove_expired_sessions(sessions: Arc<SessionManager>) {
    let mut interval = tokio::time::interval(SESSION_CLEANUP_INTERVAL);
    loop {
        interval.tick().await;
        sessions.cleanup_expired();
    }
}

/// Refuse settings that ask for what the server can't do. Otherwise it would start, and nobody
/// would notice that it works differently.
fn refuse_unusable_settings(settings: &[(OsString, OsString)]) -> Result<()> {
    let is_off = |value: &OsString| {
        ["0", "false", "no", "off"]
            .iter()
            .any(|off| value.eq_ignore_ascii_case(off))
    };
    let without_cluster = settings
        .iter()
        .any(|(name, value)| name == "HSM_CLUSTER_ENABLED" && is_off(value));
    let mut unusable: Vec<String> = settings
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .filter_map(|(name, value)| {
            let name = name.to_str()?;
            let reason = match name {
                "HSM_FIPS_MODE" if !is_off(value) => "it has no FIPS mode",
                "HSM_CLUSTER_ENABLED"
                | "HSM_CLUSTER_NODE_ID"
                | "HSM_CLUSTER_BIND_ADDR"
                | "HSM_CLUSTER_PEERS"
                    if !without_cluster =>
                {
                    "it can't form a cluster"
                }
                // Such names are for a configuration file, for example `HSM_SERVER__PORT`.
                _ if name.starts_with("HSM_") && name.contains("__") => {
                    "it has no setting with this name"
                }
                _ => return None,
            };
            Some(format!("{name} ({reason})"))
        })
        .collect();
    unusable.sort();
    anyhow::ensure!(
        unusable.is_empty(),
        "The server can't apply these settings: {}. Remove them. \
         `hsm-server --help` lists all settings",
        unusable.join(", ")
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args)?;

    info!("Starting HSM Server v{}", env!("CARGO_PKG_VERSION"));
    refuse_unusable_settings(&std::env::vars_os().collect::<Vec<_>>())?;

    // Validate TLS args
    if args.tls_cert.is_some() != args.tls_key.is_some() {
        anyhow::bail!("Both --tls-cert and --tls-key must be provided together");
    }

    // Secure by default: the crypto API must not be exposed without TLS and
    // mutual (client-certificate) authentication.
    let tls_enabled = args.tls_cert.is_some() && args.tls_key.is_some();
    if args.allow_insecure_transport {
        warn!(
            "HSM_ALLOW_INSECURE_TRANSPORT is set: the crypto API may run without TLS \
             and/or without mTLS client authentication. This is for LOCAL DEVELOPMENT \
             ONLY — never use it in production."
        );
    }
    check_transport_security(
        tls_enabled,
        args.tls_ca.is_some(),
        args.allow_insecure_transport,
    )?;
    let clients = load_clients(&args)?;
    let console = args.console_dir.as_deref().map(Console::load).transpose();
    let console = console.context("HSM_CONSOLE_DIR does not have the web console")?;

    // Initialize components
    let session_manager = Arc::new(SessionManager::new(args.session_timeout));
    tokio::spawn(remove_expired_sessions(session_manager.clone()));
    // The master key encrypts stored keys and protects the audit log. It is only
    // there when HSM_DATA_DIR is configured.
    let master_key = match args.data_dir {
        Some(_) => Some(load_master_key(&args)?),
        None => None,
    };
    let audit_key = master_key.as_ref().map(audit_checkpoint_key).transpose()?;
    // Key manager: encrypted-at-rest persistent storage when HSM_DATA_DIR is
    // configured (keys survive restart), in-memory otherwise.
    let key_manager = Arc::new(build_key_manager(&args, master_key)?);

    // Initialize the tamper-evident audit logger. The REST API records an event
    // before each change and before it returns a signature, and refuses the
    // request if that fails. The /audit endpoint reads from this same logger.
    let audit_logger = Arc::new(open_audit_log(&args.audit_dir, audit_key)?);

    // Create REST API state, wiring the authorization managers (RBAC,
    // namespaces, ACLs are constructed inside AppState) and the audit logger.
    let mut app_state = AppState::with_key_manager(session_manager.clone(), key_manager.clone())
        .with_clients(clients)
        .with_audit_logger(audit_logger);
    if let Some(console) = console {
        info!("The web console is at /console");
        app_state = app_state.with_console(console);
    }

    // Build REST API router
    let rest_app = hsm_rest_api::create_router(app_state.clone());

    // Build metrics/health router. The REST API counts the operations.
    let metrics = app_state.metrics.clone();
    let (keys, sessions) = (key_manager.clone(), session_manager.clone());
    metrics
        .show_inventory(move || inventory(&keys, &sessions))
        .context("Failed to initialize the metrics")?;
    let metrics_app = create_metrics_router(ServerState {
        metrics,
        session_manager,
        key_manager,
    });

    // Start REST API server
    let rest_addr: SocketAddr = format!("0.0.0.0:{}", args.rest_port).parse()?;

    // Start metrics server
    let metrics_addr: SocketAddr = format!("0.0.0.0:{}", args.metrics_port).parse()?;

    // Bind listeners
    let rest_listener = tokio::net::TcpListener::bind(rest_addr)
        .await
        .context("Failed to bind REST server")?;
    let metrics_listener = tokio::net::TcpListener::bind(metrics_addr)
        .await
        .context("Failed to bind metrics server")?;

    // Shutdown coordination
    let shutdown_token = CancellationToken::new();

    // Optionally configure TLS for REST API
    let rest_server = if let (Some(cert_path), Some(key_path)) = (&args.tls_cert, &args.tls_key) {
        info!("REST API listening on {} (TLS enabled)", rest_addr);
        let tls_config = build_tls_config(cert_path, key_path, args.tls_ca.as_deref())
            .context("Failed to configure TLS")?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
        let token = shutdown_token.clone();
        let serve_cfg = ServeTlsConfig::new(args.max_connections, args.tls_handshake_timeout);
        tokio::spawn(serve_tls(
            rest_listener,
            rest_app,
            acceptor,
            token,
            serve_cfg,
        ))
    } else {
        warn!(
            "REST API listening on {} (TLS disabled - NOT recommended for production)",
            rest_addr
        );
        let token = shutdown_token.clone();
        tokio::spawn(async move {
            let rest_app = rest_app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(rest_listener, rest_app)
                .with_graceful_shutdown(token.cancelled_owned())
                .await
            {
                error!("REST server error: {}", e);
            }
        })
    };

    info!("Metrics endpoint listening on {}", metrics_addr);
    let token = shutdown_token.clone();
    let metrics_server = tokio::spawn(async move {
        if let Err(e) = axum::serve(metrics_listener, metrics_app)
            .with_graceful_shutdown(token.cancelled_owned())
            .await
        {
            error!("Metrics server error: {}", e);
        }
    });

    info!("HSM Server started successfully");

    // Wait for shutdown signal or server completion
    tokio::select! {
        _ = shutdown_signal() => {
            info!("Shutdown signal received, stopping servers...");
            shutdown_token.cancel();
        }
        result = rest_server => {
            match result {
                Ok(()) => info!("REST server exited"),
                Err(e) => error!("REST server task failed: {}", e),
            }
        }
        result = metrics_server => {
            match result {
                Ok(()) => info!("Metrics server exited"),
                Err(e) => error!("Metrics server task failed: {}", e),
            }
        }
    }

    // Complete the changes that are under way, so that the audit log gets their
    // results, then flush and stop the audit writer.
    app_state.shutdown().await;

    info!("HSM Server stopped");
    Ok(())
}

/// Build a rustls ServerConfig from cert and key files.
/// When `ca_path` is provided, client certificate verification is enforced (mTLS).
fn build_tls_config(
    cert_path: &str,
    key_path: &str,
    ca_path: Option<&str>,
) -> Result<rustls::ServerConfig> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("Failed to read TLS certificate: {}", cert_path))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("Failed to parse TLS certificates")?;

    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("Failed to read TLS key: {}", key_path))?;

    let config = if let Some(ca) = ca_path {
        info!("mTLS enabled — requiring client certificates");
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca)
            .with_context(|| format!("Failed to read CA certificate: {}", ca))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to parse CA certificates")?;

        let mut root_store = rustls::RootCertStore::empty();
        for cert in ca_certs {
            root_store
                .add(cert)
                .context("Failed to add CA certificate to root store")?;
        }

        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .build()
        .context("Failed to build client certificate verifier")?;

        rustls_server_builder()
            .context("Failed to select TLS protocol versions")?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("Failed to build mTLS config")?
    } else {
        rustls_server_builder()
            .context("Failed to select TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("Failed to build TLS config")?
    };

    Ok(config)
}

/// rustls 0.23.49 requires an explicit CryptoProvider when both `ring` and
/// `aws-lc-rs` are in the graph. Production TLS and the handshake tests pin
/// aws-lc-rs (PQ-capable; rustls's default), matching `ensure_crypto_provider`.
fn rustls_server_builder(
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
}

/// Resource limits applied to the production TLS listener.
///
/// These bound the work an unauthenticated peer can force the server to hold:
/// a maximum number of concurrent connections (file descriptors + tasks) and a
/// hard deadline on the pre-auth TLS handshake.
#[derive(Clone)]
struct ServeTlsConfig {
    /// Bounds concurrent (in-flight) connections. A permit is acquired before
    /// the TLS handshake starts and released when the connection task ends.
    connection_limit: Arc<Semaphore>,
    /// Maximum duration allowed for the TLS handshake to complete.
    handshake_timeout: Duration,
}

impl ServeTlsConfig {
    /// Build a config from a maximum connection count and handshake timeout
    /// (in seconds).
    ///
    /// `max_connections` is clamped to at least 1 so the listener can always
    /// make forward progress even if misconfigured to 0. `handshake_timeout`
    /// is likewise clamped to a minimum of 1 second.
    fn new(max_connections: usize, handshake_timeout_secs: u64) -> Self {
        let max_connections = max_connections.max(1);
        let handshake_timeout_secs = handshake_timeout_secs.max(1);
        Self {
            connection_limit: Arc::new(Semaphore::new(max_connections)),
            handshake_timeout: Duration::from_secs(handshake_timeout_secs),
        }
    }
}

/// Outcome of a timeout-bounded TLS handshake attempt.
enum HandshakeOutcome<S> {
    /// Handshake completed; the negotiated TLS stream is returned.
    Completed(S),
    /// The handshake itself failed (e.g. bad ClientHello, cert error).
    Failed(std::io::Error),
    /// The handshake deadline elapsed before completion (slowloris-on-TLS).
    TimedOut,
}

/// Perform a TLS handshake bounded by `timeout`.
///
/// A peer that connects but withholds or trickles its ClientHello cannot pin
/// the task indefinitely: once `timeout` elapses the in-progress handshake is
/// dropped and [`HandshakeOutcome::TimedOut`] is returned, releasing the
/// underlying socket.
async fn tls_handshake_with_timeout<IO>(
    acceptor: &tokio_rustls::TlsAcceptor,
    stream: IO,
    timeout: Duration,
) -> HandshakeOutcome<tokio_rustls::server::TlsStream<IO>>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match tokio::time::timeout(timeout, acceptor.accept(stream)).await {
        Ok(Ok(s)) => HandshakeOutcome::Completed(s),
        Ok(Err(e)) => HandshakeOutcome::Failed(e),
        Err(_elapsed) => HandshakeOutcome::TimedOut,
    }
}

/// Serve HTTP over TLS using tokio-rustls with graceful shutdown support.
///
/// Each accepted connection is gated behind a semaphore ([`ServeTlsConfig`])
/// bounding concurrency, and its TLS handshake is bounded by a timeout so a
/// slow or stalled peer cannot pin a task and file descriptor pre-auth.
async fn serve_tls(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    acceptor: tokio_rustls::TlsAcceptor,
    shutdown: CancellationToken,
    config: ServeTlsConfig,
) {
    use hyper_util::rt::TokioIo;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                info!("TLS server shutting down gracefully");
                break;
            }
            result = listener.accept() => {
                let (stream, addr) = match result {
                    Ok(conn) => conn,
                    Err(e) => {
                        error!("Failed to accept connection: {}", e);
                        continue;
                    }
                };

                // Acquire a connection permit BEFORE spawning work. This caps
                // the number of in-flight pre-auth handshakes; when the limit
                // is reached the accept loop pauses here, applying backpressure
                // rather than spawning unbounded tasks. The permit is held by
                // the spawned task and released (via Drop) when it completes.
                let permit = match Arc::clone(&config.connection_limit).acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        // Semaphore closed — only happens on shutdown.
                        break;
                    }
                };

                let acceptor = acceptor.clone();
                let app = app.clone();
                let handshake_timeout = config.handshake_timeout;

                tokio::spawn(async move {
                    // The permit is moved into this task and dropped when the
                    // task returns, releasing the slot for the next connection.
                    let _permit = permit;

                    let tls_stream = match tls_handshake_with_timeout(
                        &acceptor,
                        stream,
                        handshake_timeout,
                    )
                    .await
                    {
                        HandshakeOutcome::Completed(s) => s,
                        HandshakeOutcome::Failed(e) => {
                            warn!("TLS handshake failed from {}: {}", addr, e);
                            return;
                        }
                        HandshakeOutcome::TimedOut => {
                            warn!(
                                "TLS handshake from {} timed out after {:?}; dropping connection",
                                addr, handshake_timeout
                            );
                            return;
                        }
                    };

                    // Who sends the requests of this connection. The handshake has checked
                    // the certificate.
                    let certificates = tls_stream.get_ref().1.peer_certificates();
                    let certificate = certificates.and_then(|certificates| {
                        ClientCertificate::from_der(certificates.first()?)
                            .inspect_err(|e| warn!("Can't read the certificate of {addr}: {e}"))
                            .ok()
                    });
                    let app = ServiceBuilder::new()
                        .layer(Extension(ConnectInfo(addr)))
                        .option_layer(certificate.map(Extension))
                        .service(app);

                    let io = TokioIo::new(tls_stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);

                    if let Err(e) =
                        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                            .serve_connection(io, service)
                            .await
                    {
                        warn!("Connection error from {}: {}", addr, e);
                    }
                });
            }
        }
    }
}

/// Initialize logging based on configuration
fn init_logging(args: &Args) -> Result<()> {
    let log_level = match args.log_level.to_lowercase().as_str() {
        "trace" => Level::TRACE,
        "debug" => Level::DEBUG,
        "info" => Level::INFO,
        "warn" => Level::WARN,
        "error" => Level::ERROR,
        _ => Level::INFO,
    };

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level.to_string()));

    if args.json_logs {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
    }

    Ok(())
}

/// Count the keys and the sessions.
fn inventory(keys: &DefaultKeyManager, sessions: &SessionManager) -> Inventory {
    let keys = keys.count_keys().into_iter();
    let keys = keys.map(|((namespace, key_type, state), count)| KeyCount {
        namespace,
        key_type: key_type.name(),
        state: state.name(),
        count,
    });
    Inventory {
        keys: keys.collect(),
        sessions: sessions.active_session_count(),
    }
}

/// Create the metrics/health router
fn create_metrics_router(state: ServerState) -> axum::Router {
    use axum::{routing::get, Router};

    Router::new()
        .route("/metrics", get(metrics_handler))
        // Liveness: shallow "is the process responsive" check. A degraded
        // dependency must NOT fail this probe — that would restart-loop a pod
        // that is merely unable to serve, not dead. Readiness handles that.
        .route("/live", get(liveness_handler))
        // Readiness/health: deep subsystem check; returns 503 when degraded so
        // k8s removes the pod from service endpoints without killing it.
        .route("/health", get(health_handler))
        .with_state(state)
}

/// Liveness handler — confirms the process and async runtime are responsive.
/// Intentionally does no subsystem checks; if the runtime is wedged the request
/// simply will not be answered and the probe times out.
async fn liveness_handler() -> Response {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({ "status": "alive" })),
    )
        .into_response()
}

/// Metrics endpoint handler
async fn metrics_handler(State(state): State<ServerState>) -> Response {
    let encoder = TextEncoder::new();
    let metric_families = state.metrics.gather();

    match encoder.encode_to_string(&metric_families) {
        Ok(encoded) => (
            StatusCode::OK,
            [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
            encoded,
        )
            .into_response(),
        Err(e) => {
            error!("Failed to encode metrics: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to encode metrics: {}", e),
            )
                .into_response()
        }
    }
}

/// Health check handler — checks subsystem status
async fn health_handler(State(state): State<ServerState>) -> Response {
    let mut status = "healthy";
    let mut components = serde_json::Map::new();

    // Check session manager
    let session_count = state.session_manager.active_session_count();
    components.insert(
        "session_manager".to_string(),
        serde_json::json!({ "status": "healthy", "active_sessions": session_count }),
    );

    // Check key manager
    let km: &dyn KeyManager = &*state.key_manager;
    match km.list_keys("default", KeyFilter::default()) {
        Ok(_) => {
            components.insert(
                "key_manager".to_string(),
                serde_json::json!({ "status": "healthy" }),
            );
        }
        Err(e) => {
            status = "degraded";
            let err_msg = e.to_string();
            components.insert(
                "key_manager".to_string(),
                serde_json::json!({ "status": "degraded", "error": err_msg }),
            );
        }
    }

    let body = serde_json::json!({
        "status": status,
        "version": env!("CARGO_PKG_VERSION"),
        "components": components,
    });

    let status_code = if status == "healthy" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (status_code, axum::Json(body)).into_response()
}

/// Wait for shutdown signal (SIGTERM or SIGINT)
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = signal::ctrl_c().await {
            error!("Failed to install Ctrl+C handler: {}", e);
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                error!("Failed to install SIGTERM handler: {}", e);
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hsm_audit::EventType;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn transport_security_requires_tls_and_mtls_by_default() {
        // No TLS at all → rejected.
        assert!(check_transport_security(false, false, false).is_err());
        // TLS but no client-auth CA (server-only TLS) → rejected.
        assert!(check_transport_security(true, false, false).is_err());
        // TLS + client-auth CA → accepted.
        assert!(check_transport_security(true, true, false).is_ok());
    }

    #[test]
    fn transport_security_insecure_flag_allows_anything() {
        // The explicit dev opt-out permits every configuration.
        assert!(check_transport_security(false, false, true).is_ok());
        assert!(check_transport_security(true, false, true).is_ok());
        assert!(check_transport_security(true, true, true).is_ok());
    }

    #[test]
    fn master_key_from_hex_validates_length_and_encoding() {
        // 32 bytes of valid hex → ok.
        assert!(master_key_from_hex(&"11".repeat(32)).is_ok());
        // Not hex → error.
        assert!(master_key_from_hex("not-hex").is_err());
        // Wrong length (16 bytes) → rejected by MasterKey::from_bytes.
        assert!(master_key_from_hex(&"22".repeat(16)).is_err());
    }

    #[test]
    fn master_key_reconstructs_from_shamir_shares() {
        use hsm_backup::split_master_key;

        let key_bytes = vec![0x33u8; 32];
        let shares = split_master_key(&key_bytes, 3, 5).expect("split into 3-of-5");

        // Sanity: the Shamir round-trip recovers the original key bytes.
        let recovered = recover_master_key(&shares[..3]).expect("recover");
        assert_eq!(recovered.to_vec(), key_bytes);

        // Write a threshold (3) of the shares as JSON files and reconstruct from
        // the directory, exercising the server's file-reading path end to end.
        let dir = tempfile::tempdir().expect("tempdir");
        for (i, share) in shares.iter().take(3).enumerate() {
            std::fs::write(
                dir.path().join(format!("share-{i}.json")),
                serde_json::to_vec(share).expect("serialize share"),
            )
            .expect("write share");
        }
        assert!(reconstruct_master_key_from_shares(dir.path().to_str().unwrap()).is_ok());
    }

    #[test]
    fn master_key_reconstruction_fails_below_threshold() {
        use hsm_backup::split_master_key;

        let shares = split_master_key(&[0x44u8; 32], 3, 5).expect("split");
        let dir = tempfile::tempdir().expect("tempdir");
        // Only 2 of the required 3 shares present.
        for (i, share) in shares.iter().take(2).enumerate() {
            std::fs::write(
                dir.path().join(format!("share-{i}.json")),
                serde_json::to_vec(share).expect("serialize"),
            )
            .expect("write");
        }
        assert!(reconstruct_master_key_from_shares(dir.path().to_str().unwrap()).is_err());
    }

    /// Anybody can compute the hashes of a log, but not the tag of its checkpoint.
    #[tokio::test]
    async fn audit_log_needs_the_key_it_was_written_with() {
        let key = |byte| {
            let master_key = MasterKey::from_bytes(vec![byte; 32]).expect("32 bytes");
            audit_checkpoint_key(&master_key).expect("derive")
        };
        for (written_with, accepted) in [
            (Some(key(0x11)), true),
            (Some(key(0x22)), false),
            (None, false),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let dir = dir.path().to_str().expect("UTF-8 path");
            let log = open_audit_log(dir, written_with).expect("new log");
            log.log_success(EventType::Sign, "sign", "default", "client-1", None)
                .await
                .expect("log");
            log.shutdown().await;

            assert_eq!(open_audit_log(dir, Some(key(0x11))).is_ok(), accepted);
        }
    }

    /// The server refuses its log when this key changes.
    #[test]
    fn audit_checkpoint_key_is_fixed() {
        use secrecy::ExposeSecret;

        let master_key = MasterKey::from_bytes(vec![0x11; 32]).expect("32 bytes");
        let key = audit_checkpoint_key(&master_key).expect("derive");
        assert_eq!(
            hex::encode(key.expose_secret()),
            "1365cb411a53aa1bb1cdaba2d718e2584a7cf335c7baecd3cc4dae1a101624fd"
        );
    }

    /// Install a rustls crypto provider for the process if one isn't already
    /// set. Both `ring` and `aws-lc-rs` are present transitively, so rustls
    /// cannot auto-select; the tests pin aws-lc-rs (PQ-capable; rustls's
    /// default). Idempotent: a second call (already-installed) is ignored.
    fn ensure_crypto_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    // --- Connection-cap (semaphore) wiring ------------------------------------

    /// The semaphore must expose exactly `max_connections` permits, refuse to
    /// hand out more once exhausted, and free a slot when a permit is dropped.
    ///
    /// Pre-fix there was no semaphore at all, so an unbounded number of
    /// connections (and pre-auth handshake tasks) could be spawned. This test
    /// pins the cap-and-release contract the fix relies on.
    #[tokio::test]
    async fn serve_tls_config_caps_and_releases_permits() {
        let cfg = ServeTlsConfig::new(2, 10);

        // Two permits available, third must fail while both are held.
        let p1 = Arc::clone(&cfg.connection_limit)
            .try_acquire_owned()
            .expect("first permit should be available");
        let p2 = Arc::clone(&cfg.connection_limit)
            .try_acquire_owned()
            .expect("second permit should be available");
        assert_eq!(cfg.connection_limit.available_permits(), 0);
        assert!(
            Arc::clone(&cfg.connection_limit)
                .try_acquire_owned()
                .is_err(),
            "third concurrent connection must be refused once the cap is reached"
        );

        // Dropping a permit (connection task ends) releases exactly one slot.
        drop(p1);
        assert_eq!(cfg.connection_limit.available_permits(), 1);
        let p3 = Arc::clone(&cfg.connection_limit)
            .try_acquire_owned()
            .expect("a slot should be free after a permit is dropped");

        drop(p2);
        drop(p3);
        assert_eq!(cfg.connection_limit.available_permits(), 2);
    }

    /// A misconfigured `max_connections = 0` must not deadlock the listener:
    /// the cap is clamped to at least one permit, and the handshake timeout is
    /// clamped to at least one second.
    #[tokio::test]
    async fn serve_tls_config_clamps_zero_to_safe_minimums() {
        let cfg = ServeTlsConfig::new(0, 0);
        assert_eq!(
            cfg.connection_limit.available_permits(),
            1,
            "zero max_connections must clamp to one usable permit"
        );
        assert!(
            cfg.handshake_timeout >= Duration::from_secs(1),
            "zero handshake timeout must clamp to at least one second"
        );
    }

    // --- TLS handshake timeout (slowloris) ------------------------------------

    fn test_acceptor() -> tokio_rustls::TlsAcceptor {
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        ensure_crypto_provider();

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));

        let config = rustls_server_builder()
            .expect("aws-lc-rs supports the rustls default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("build server config");
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    /// Regression for HIGH #19: a peer that connects but never sends a
    /// ClientHello (slowloris-on-TLS) must NOT pin the handshake task forever.
    ///
    /// Pre-fix, `acceptor.accept(stream).await` had no deadline, so this future
    /// never resolves — the task and file descriptor leak. With the timeout
    /// wrapper, the handshake is abandoned once the deadline elapses.
    ///
    /// Uses `start_paused` so the (10s) timeout is exercised deterministically
    /// without real wall-clock waiting: tokio auto-advances time when the
    /// runtime is otherwise idle.
    #[tokio::test(start_paused = true)]
    async fn tls_handshake_with_timeout_fires_on_silent_peer() {
        let acceptor = test_acceptor();

        // A silent, in-memory peer: an in-process duplex stream held open but
        // never written to (no ClientHello is ever sent). Using an in-memory
        // stream rather than a real TCP socket keeps this test DETERMINISTIC
        // under `start_paused` — there is no real socket I/O to race the virtual
        // clock, so `acceptor.accept` stays pending and the 10s timeout fires
        // reliably. `_client_half` must stay in scope so the read side blocks
        // (pending) rather than observing EOF. (A prior version used a real
        // TcpStream and was flaky: the rustls read occasionally errored before
        // the virtual timeout elapsed, yielding Failed instead of TimedOut.)
        let (server_stream, _client_half) = tokio::io::duplex(1024);

        let timeout = Duration::from_secs(10);
        let outcome = tls_handshake_with_timeout(&acceptor, server_stream, timeout).await;

        match outcome {
            HandshakeOutcome::TimedOut => {}
            HandshakeOutcome::Completed(_) => {
                panic!("handshake unexpectedly completed against a silent peer")
            }
            HandshakeOutcome::Failed(e) => {
                panic!("expected a timeout, got handshake failure: {e}")
            }
        }
    }

    /// The timeout wrapper must not break the happy path: a genuine TLS client
    /// completing its handshake within the deadline yields a negotiated stream.
    /// This proves the slowloris fix doesn't reject legitimate connections.
    #[tokio::test]
    async fn tls_handshake_with_timeout_completes_real_handshake() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let acceptor = test_acceptor();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");

        // Client side: trust the self-signed cert via a custom verifier so the
        // handshake completes without a real CA.
        let client = tokio::spawn(async move {
            let connector = tokio_rustls::TlsConnector::from(Arc::new(
                client_config_trust_all().with_no_client_auth(),
            ));
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .expect("client connect");
            let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .expect("client TLS handshake");
            // Exchange a byte to confirm the channel is live.
            tls.write_all(b"x").await.expect("client write");
            let mut buf = [0u8; 1];
            tls.read_exact(&mut buf).await.expect("client read");
            assert_eq!(&buf, b"y");
        });

        let (server_stream, _peer) = listener.accept().await.expect("accept");
        let timeout = Duration::from_secs(10);

        let outcome = tls_handshake_with_timeout(&acceptor, server_stream, timeout).await;
        let mut tls = match outcome {
            HandshakeOutcome::Completed(s) => s,
            HandshakeOutcome::TimedOut => panic!("legitimate handshake timed out"),
            HandshakeOutcome::Failed(e) => panic!("legitimate handshake failed: {e}"),
        };

        let mut buf = [0u8; 1];
        tls.read_exact(&mut buf).await.expect("server read");
        assert_eq!(&buf, b"x");
        tls.write_all(b"y").await.expect("server write");

        client.await.expect("client task");
    }

    /// rustls client config that accepts any server certificate — for tests
    /// only, so a self-signed server cert handshakes successfully.
    fn client_config_trust_all(
    ) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert> {
        ensure_crypto_provider();

        #[derive(Debug)]
        struct NoVerify;

        impl rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls_pki_types::CertificateDer<'_>,
                _intermediates: &[rustls_pki_types::CertificateDer<'_>],
                _server_name: &rustls_pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls_pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the rustls default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
    }

    // --- Clients with certificates --------------------------------------------

    /// An authority that issues certificates
    struct Authority {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        /// The certificate of this authority, if another one has issued it
        certificate: Option<rcgen::Certificate>,
    }

    /// The certificate and the private key of a client or of the server
    struct Credentials {
        certificate: rcgen::Certificate,
        key: rcgen::KeyPair,
        /// What the client sends after its own certificate
        issuer: Option<rustls_pki_types::CertificateDer<'static>>,
    }

    impl Authority {
        fn new() -> Self {
            let (params, key) = Self::params("authority");
            Self {
                params,
                key,
                certificate: None,
            }
        }

        /// An authority whose certificate this one has issued
        fn delegate(&self, common_name: &str) -> Self {
            let (params, key) = Self::params(common_name);
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let certificate = Some(params.signed_by(&key, &issuer).expect("certificate"));
            Self {
                params,
                key,
                certificate,
            }
        }

        fn params(common_name: &str) -> (rcgen::CertificateParams, rcgen::KeyPair) {
            let mut params = rcgen::CertificateParams::default();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.distinguished_name = name(common_name);
            (params, rcgen::KeyPair::generate().expect("key"))
        }

        fn issue(&self, common_name: &str) -> Credentials {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.distinguished_name = name(common_name);
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let key = rcgen::KeyPair::generate().expect("key");
            let certificate = params.signed_by(&key, &issuer).expect("certificate");
            let issuer = self.certificate.as_ref().map(|own| own.der().clone());
            Credentials {
                certificate,
                key,
                issuer,
            }
        }
    }

    fn name(common_name: &str) -> rcgen::DistinguishedName {
        let mut name = rcgen::DistinguishedName::new();
        name.push(rcgen::DnType::CommonName, common_name);
        name
    }

    /// A server that only accepts connections with certificates of its authority
    struct TlsServer {
        address: SocketAddr,
        log: Arc<AsyncAuditLogger>,
        _dir: tempfile::TempDir,
    }

    impl TlsServer {
        async fn start(authority: &Authority, clients: ClientList) -> Self {
            ensure_crypto_provider();
            let dir = tempfile::tempdir().expect("tempdir");
            let path = |name| dir.path().join(name).to_str().expect("UTF-8").to_string();
            let file = |name, content: String| {
                std::fs::write(path(name), content).expect("write");
                path(name)
            };
            let server = authority.issue("server");
            let ca = authority.params.self_signed(&authority.key).unwrap();
            let config = build_tls_config(
                &file("server.crt", server.certificate.pem()),
                &file("server.key", server.key.serialize_pem()),
                Some(&file("ca.crt", ca.pem())),
            )
            .expect("config");

            let log = Arc::new(open_audit_log(&path("audit"), None).expect("new log"));
            let state = AppState::new(Arc::new(SessionManager::new(3600)))
                .with_clients(clients)
                .with_audit_logger(log.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(serve_tls(
                listener,
                hsm_rest_api::create_router(state),
                tokio_rustls::TlsAcceptor::from(Arc::new(config)),
                CancellationToken::new(),
                ServeTlsConfig::new(10, 10),
            ));
            let _dir = dir;
            Self { address, log, _dir }
        }

        /// Send a request over a new connection, and return the status and the body of the
        /// answer. The server refuses the connection without a valid certificate.
        async fn send(
            &self,
            client: Option<&Credentials>,
            request: &str,
            token: &str,
        ) -> std::io::Result<(u16, serde_json::Value)> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let config = client_config_trust_all();
            let config = match client {
                Some(Credentials {
                    certificate,
                    key,
                    issuer,
                }) => {
                    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
                    let own = certificate.der().clone();
                    config
                        .with_client_auth_cert(
                            [own].into_iter().chain(issuer.clone()).collect(),
                            key,
                        )
                        .expect("client config")
                }
                None => config.with_no_client_auth(),
            };
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let stream = tokio::net::TcpStream::connect(self.address).await?;
            let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut stream = connector.connect(name, stream).await?;
            let request = format!(
                "{request} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await?;
            let (head, body) = answer.split_once("\r\n\r\n").expect("an answer");
            let status = head.split(' ').nth(1).unwrap().parse().unwrap();
            Ok((status, serde_json::from_str(body).unwrap_or_default()))
        }
    }

    /// Whoever reads the audit log must be able to tell where a request without a session
    /// came from.
    #[tokio::test]
    async fn audit_log_names_the_certificate_and_address_of_a_client() {
        let authority = Authority::new();
        let server = TlsServer::start(&authority, ClientList::default()).await;
        let client = authority.issue("service-a");
        let (status, _) = server.send(Some(&client), "GET /keys", "").await.unwrap();
        assert_eq!(status, 401);

        let (entries, _) = server.log.find_events(usize::MAX, |_| true);
        assert_eq!(entries.len(), 1);
        let metadata = entries[0].metadata.as_ref().expect("metadata");
        assert_eq!(metadata["certificate"], "service-a");
        let address: SocketAddr = metadata["address"].as_str().unwrap().parse().unwrap();
        assert_eq!(address.ip(), server.address.ip());
        assert_ne!(address.port(), server.address.port());
    }

    /// The certificate of the connection is the proof, for the sign-in and for each request.
    #[tokio::test]
    async fn clients_in_the_list_sign_in_with_their_certificates() {
        let clients = r#"
            [[client]]
            common_name = "service-a"
            namespace = "production"
            roles = ["operator"]

            [[client]]
            common_name = "service-b"
            namespace = "production"
            roles = ["operator"]
        "#;
        let authority = Authority::new();
        let server = TlsServer::start(&authority, toml::from_str(clients).unwrap()).await;
        let (first, second) = (authority.issue("service-a"), authority.issue("service-b"));

        let login = "POST /auth/login";
        let (status, answer) = server.send(Some(&first), login, "").await.unwrap();
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["user"]["username"], "service-a");
        assert_eq!(answer["user"]["namespace"], "production");
        let token = answer["token"].as_str().unwrap();
        let (status, answer) = server.send(Some(&first), "GET /keys", token).await.unwrap();
        assert_eq!((status, &answer["total"]), (200, &0.into()), "{answer}");

        // Another client can't use the session, nor the same one with another certificate.
        for other in [&second, &authority.issue("service-a")] {
            let (status, _) = server.send(Some(other), "GET /keys", token).await.unwrap();
            assert_eq!(status, 401);
        }
        // If there is another authority in between, the client is still the one that its
        // own certificate names.
        let client = authority.delegate("service-a").issue("service-b");
        let (status, answer) = server.send(Some(&client), login, "").await.unwrap();
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["user"]["username"], "service-b");
        // A certificate alone is not enough.
        let unknown = authority.issue("admin");
        let (status, _) = server.send(Some(&unknown), login, "").await.unwrap();
        assert_eq!(status, 401);
        // Only certificates of this authority count, and nothing works without one.
        let foreign = Authority::new().issue("service-a");
        for client in [Some(&foreign), None] {
            for request in [login, "GET /keys", "GET /health"] {
                assert!(server.send(client, request, token).await.is_err());
            }
        }
    }

    /// With a list, the server starts only if it can use it.
    #[test]
    fn a_list_of_clients_has_to_be_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("clients.toml");
        let load = |content: Option<&str>, options: &[&str]| {
            let _ = std::fs::remove_file(&path);
            if let Some(content) = content {
                std::fs::write(&path, content).expect("write");
            }
            let path = path.to_str().unwrap();
            let args = ["hsm-server", "--clients-file", path];
            load_clients(&Args::parse_from(args.iter().chain(options)))
        };
        let client = "[[client]]\ncommon_name = \"a\"\nnamespace = \"n\"\nroles = [\"user\"]\n";
        let tls_ca = ["--tls-ca", "ca.crt"];
        assert_eq!(load(Some(client), &tls_ca).unwrap().len(), 1);
        assert!(load(Some("# no client yet"), &tls_ca).unwrap().is_empty());

        let error =
            |content, options: &[&str]| format!("{:#}", load(content, options).unwrap_err());
        assert!(error(None, &tls_ca).contains("failed to read HSM_CLIENTS_FILE"));
        assert!(error(Some(client), &[]).contains("HSM_CLIENTS_FILE needs HSM_TLS_CA"));
        for (content, message) in [
            ("[[client]", "line 1"),
            ("[[clients]]", "unknown field `clients`"),
            (&client.replace("user", "root"), "invalid role: root"),
            (&client.repeat(2), "client \"a\" is in the list twice"),
        ] {
            let error = error(Some(content), &tls_ca);
            assert!(error.contains("not a valid list of clients"), "{error}");
            assert!(error.contains(message), "{error}");
        }

        let args = Args::parse_from(["hsm-server"]);
        assert!(load_clients(&args).unwrap().is_empty());
    }

    /// The settings are options and environment variables. A server that is told to read them
    /// from a file must not start with other ones.
    #[test]
    fn a_configuration_file_is_refused() {
        for option in ["--config", "-c"] {
            let error = Args::try_parse_from(["hsm-server", option, "hsm.toml"]).unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
            assert!(error.to_string().contains(option), "{error}");
        }
    }

    /// A server that is told to form a cluster or to work in FIPS mode must not start without it.
    #[test]
    fn settings_that_the_server_cannot_apply_are_refused() {
        let check = |settings: &[(&str, &str)]| {
            let settings: Vec<_> = settings
                .iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect();
            refuse_unusable_settings(&settings).map_err(|error| error.to_string())
        };
        for (name, value) in [
            ("HSM_FIPS_MODE", "true"),
            ("HSM_FIPS_MODE", "1"),
            ("HSM_FIPS_MODE", "Yes"),
            ("HSM_CLUSTER_ENABLED", "true"),
            ("HSM_CLUSTER_NODE_ID", "node-1"),
            ("HSM_CLUSTER_BIND_ADDR", "0.0.0.0:7000"),
            ("HSM_CLUSTER_PEERS", "node-2:10.0.1.2:7000"),
            ("HSM_STORAGE__DATA_DIR", "/data/hsm"),
            ("HSM_SECURITY__ENCRYPTION_AT_REST", "false"),
        ] {
            let error = check(&[(name, value)]).unwrap_err();
            assert!(error.contains(name), "{error}");
        }

        // The message names all of them. A value can be secret, so it has none.
        let settings = [
            ("HSM_DATA_DIR", "/data/hsm"),
            ("HSM_SERVER__PORT", "9000"),
            ("HSM_FIPS_MODE", "true"),
        ];
        let error = check(&settings).unwrap_err();
        assert!(error.contains("HSM_FIPS_MODE") && error.contains("HSM_SERVER__PORT"));
        assert!(!error.contains("HSM_DATA_DIR") && !error.contains("9000"));

        // A node without a cluster is what the server is.
        let mut node = vec![
            ("HSM_CLUSTER_ENABLED", ""),
            ("HSM_CLUSTER_NODE_ID", "node-1"),
        ];
        let error = check(&node).unwrap_err();
        assert!(!error.contains("HSM_CLUSTER_ENABLED"), "{error}");
        node[0].1 = "false";
        assert_eq!(check(&node), Ok(()));
        let error = check(&[("HSM_FIPS_MODE", "false"), node[1]]).unwrap_err();
        assert!(!error.contains("HSM_FIPS_MODE"), "{error}");

        for (name, value) in [
            // They ask for nothing.
            ("HSM_FIPS_MODE", "False"),
            ("HSM_FIPS_MODE", "0"),
            ("HSM_FIPS_MODE", "no"),
            ("HSM_CLUSTER_ENABLED", "off"),
            ("HSM_CLUSTER_PEERS", ""),
            ("HSM_SERVER__PORT", ""),
            // Kubernetes sets such variables for its services.
            ("HSM_CLUSTER_SERVICE_HOST", "10.0.1.2"),
            ("HSM_CLUSTER_PORT", "tcp://10.0.1.2:7000"),
            ("HSM_SERVER_PORT_8443_TCP_PROTO", "tcp"),
            ("OTHER__PROGRAM", "1"),
        ] {
            assert_eq!(check(&[(name, value)]), Ok(()), "{name}={value}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_sessions_do_not_stay_in_memory() {
        let sessions = Arc::new(SessionManager::new(-1));
        tokio::spawn(remove_expired_sessions(sessions.clone()));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let [expired, valid] = ["a", "b"].map(|name| {
            let (name, namespace) = (name.to_string(), "n".to_string());
            let identity =
                hsm_auth::ClientIdentity::new(name, None, namespace, vec![], String::new());
            sessions.create_session(identity).session.id
        });
        sessions.extend_session(&valid, 24 * 60 * 60).unwrap();
        assert!(sessions.get_session(&expired).is_ok());

        tokio::time::sleep(SESSION_CLEANUP_INTERVAL).await;
        assert!(sessions.get_session(&expired).is_err());
        assert!(sessions.get_session(&valid).is_ok());
    }
}

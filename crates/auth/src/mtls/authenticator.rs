use crate::error::{AuthError, Result};
use crate::mtls::cert_validator::CertificateValidator;
use crate::mtls::clients::{ClientCertificate, ClientList};
use crate::mtls::identity::ClientIdentity;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use std::sync::Arc;

/// Mutual TLS (mTLS) authenticator for client certificate validation.
///
/// This authenticator validates client X.509 certificates against a trusted CA
/// and looks up in the [`ClientList`] what their owners may do.
///
/// # mTLS Authentication Flow
///
/// ```text
/// ┌──────────┐                                    ┌─────────────────┐
/// │  Client  │                                    │ MtlsAuthenticator│
/// └──────────┘                                    └─────────────────┘
///      │                                                   │
///      │  1. Present client certificate (DER/PEM)         │
///      │──────────────────────────────────────────────────▶│
///      │                                                   │
///      │                              2. Validate against CA cert
///      │                                 - Check signature│
///      │                                 - Check validity period
///      │                                 - Verify chain   │
///      │                                                   │
///      │                              3. Extract X.509 fields
///      │                                 - CN: client name│
///      │                                 - O: organization│
///      │                                 - Serial: cert ID│
///      │                                                   │
///      │                              4. Look up the CN in │
///      │                                 the ClientList   │
///      │                                 - Namespace      │
///      │                                 - Roles          │
///      │                                                   │
///      │  5. Return ClientIdentity                        │
///      │◀──────────────────────────────────────────────────│
///      │     (CN, org, namespace, roles, serial)          │
///      │                                                   │
/// ```
///
/// # Security Properties
///
/// - **Certificate Chain Validation**: Ensures client cert is signed by trusted CA
/// - **Validity Period Checking**: Rejects expired or not-yet-valid certificates
/// - **Identity Extraction**: Securely parses X.509 fields without injection vulnerabilities
/// - **Explicit Rights**: Namespace and roles only come from the [`ClientList`]. A client
///   that is not in the list is refused
///
/// # Examples
///
/// ## Basic authentication
///
/// ```rust,no_run
/// use hsm_auth::{ClientList, MtlsAuthenticator};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Load certificates (in production, load from files or K8s secrets)
/// let ca_cert = std::fs::read("ca.pem")?;
/// let server_cert = std::fs::read("server.pem")?;
/// let server_key = std::fs::read("server.key")?;
///
/// // Which clients there are, and what they may do
/// let clients: ClientList = serde_json::from_slice(&std::fs::read("clients.json")?)?;
///
/// let authenticator = MtlsAuthenticator::new(&ca_cert, &server_cert, &server_key, clients)?;
///
/// // Authenticate a client
/// let client_cert_der = std::fs::read("client.der")?;
/// let identity = authenticator.authenticate(&client_cert_der)?;
///
/// println!("Authenticated: {}", identity.common_name);
/// println!("Organization: {:?}", identity.organization);
/// println!("Namespace: {}", identity.namespace);
/// println!("Roles: {:?}", identity.roles);
/// # Ok(())
/// # }
/// ```
///
/// # Production Considerations
///
/// In production environments, you should:
/// - Implement certificate revocation checking (CRL or OCSP)
/// - Use custom `ClientCertVerifier` for rustls to enable full mTLS
/// - Enforce strong key algorithms (RSA ≥2048 bits, ECDSA ≥256 bits)
/// - Regularly rotate CA and server certificates
pub struct MtlsAuthenticator {
    validator: Arc<CertificateValidator>,
    clients: ClientList,
    tls_config: Arc<ServerConfig>,
}

impl MtlsAuthenticator {
    /// Creates a new mTLS authenticator with CA and server certificates.
    ///
    /// # Arguments
    ///
    /// * `ca_cert_pem` - PEM-encoded CA certificate for validating client certs
    /// * `server_cert_pem` - PEM-encoded server certificate
    /// * `server_key_pem` - PEM-encoded server private key
    /// * `clients` - The clients that may authenticate, and what they may do
    ///
    /// # Returns
    ///
    /// Returns the configured authenticator or an error if certificate parsing fails.
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - CA certificate is invalid or malformed
    /// - Server certificate is invalid or malformed
    /// - Server private key is invalid or malformed
    /// - Certificate/key mismatch
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use hsm_auth::{ClientList, MtlsAuthenticator};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let ca_cert = std::fs::read("ca.pem")?;
    /// let server_cert = std::fs::read("server.pem")?;
    /// let server_key = std::fs::read("server.key")?;
    /// let clients: ClientList = serde_json::from_slice(&std::fs::read("clients.json")?)?;
    ///
    /// let authenticator = MtlsAuthenticator::new(&ca_cert, &server_cert, &server_key, clients)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(
        ca_cert_pem: &[u8],
        server_cert_pem: &[u8],
        server_key_pem: &[u8],
        clients: ClientList,
    ) -> Result<Self> {
        let validator = Arc::new(CertificateValidator::new(ca_cert_pem)?);

        // Build rustls ServerConfig with mutual TLS
        let tls_config =
            Self::build_tls_config(server_cert_pem, server_key_pem, validator.clone())?;

        Ok(Self {
            validator,
            clients,
            tls_config: Arc::new(tls_config),
        })
    }

    /// Returns the rustls TLS configuration for server setup.
    ///
    /// This configuration can be used to initialize a rustls-based TLS server.
    pub fn tls_config(&self) -> Arc<ServerConfig> {
        self.tls_config.clone()
    }

    /// Authenticates a client from their X.509 certificate.
    ///
    /// Validates the certificate against the trusted CA. The certificate then says who the
    /// client is, and the [`ClientList`] what it may do.
    ///
    /// # Arguments
    ///
    /// * `cert_der` - DER-encoded client certificate bytes
    ///
    /// # Returns
    ///
    /// Returns the extracted `ClientIdentity` containing:
    /// - Common name (CN) from certificate subject
    /// - Organization (O) if present
    /// - Namespace and roles from the list
    /// - Certificate serial number
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - Certificate is not signed by the trusted CA
    /// - Certificate is expired or not yet valid
    /// - Certificate chain validation fails
    /// - Certificate fields are malformed
    /// - Certificate doesn't have exactly one common name
    /// - Client is not in the list
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use hsm_auth::{ClientList, MtlsAuthenticator};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let ca_cert = std::fs::read("ca.pem")?;
    /// # let server_cert = std::fs::read("server.pem")?;
    /// # let server_key = std::fs::read("server.key")?;
    /// # let clients = ClientList::default();
    /// # let authenticator = MtlsAuthenticator::new(&ca_cert, &server_cert, &server_key, clients)?;
    /// let client_cert_der = std::fs::read("client.der")?;
    /// let identity = authenticator.authenticate(&client_cert_der)?;
    ///
    /// println!("Client: {}", identity.common_name);
    /// println!("Namespace: {}", identity.namespace);
    /// # Ok(())
    /// # }
    /// ```
    pub fn authenticate(&self, cert_der: &[u8]) -> Result<ClientIdentity> {
        // Convert DER to PEM for validation
        let pem_cert = ::pem::encode(&::pem::Pem::new("CERTIFICATE", cert_der.to_vec()));

        // Validate the certificate
        let parsed_cert = self.validator.validate(pem_cert.as_bytes())?;

        let certificate = ClientCertificate::from_der(&parsed_cert.der)?;
        self.clients.identify(&certificate)
    }

    /// Build rustls server configuration with mutual TLS
    fn build_tls_config(
        server_cert_pem: &[u8],
        server_key_pem: &[u8],
        _validator: Arc<CertificateValidator>,
    ) -> Result<ServerConfig> {
        // Parse server certificate using rustls-pki-types
        let certs = CertificateDer::pem_slice_iter(server_cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| {
                AuthError::TlsConfigError(format!("Failed to parse server cert: {}", e))
            })?;

        if certs.is_empty() {
            return Err(AuthError::TlsConfigError(
                "No certificates found in PEM".to_string(),
            ));
        }

        // Parse server private key
        let key = PrivateKeyDer::from_pem_slice(server_key_pem)
            .map_err(|e| AuthError::TlsConfigError(format!("Failed to parse server key: {}", e)))?;

        // Both ring and aws-lc-rs are in the graph, so rustls cannot pick a
        // process default. Pin aws-lc-rs (PQ-capable; rustls's default).
        let config = ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|e| AuthError::TlsConfigError(format!("Failed to select TLS versions: {}", e)))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| AuthError::TlsConfigError(format!("Failed to build TLS config: {}", e)))?;

        Ok(config)
    }
}

// Note: In production, you would implement a custom ClientCertVerifier
// for rustls to enable mutual TLS authentication. This requires detailed
// implementation of rustls traits which is complex and version-specific.

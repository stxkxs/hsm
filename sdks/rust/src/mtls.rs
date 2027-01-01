//! Certificate of a client

use crate::error::{HsmError, Result};
use reqwest::{Certificate, ClientBuilder, Identity};
use std::error::Error;

/// The certificate that a client signs in with.
#[derive(Debug, Clone)]
pub struct MtlsConfig {
    identity: Identity,
    authorities: Option<Vec<Certificate>>,
}

impl MtlsConfig {
    /// Read a certificate and its private key, both in PEM format.
    ///
    /// `ca` has the authorities that may issue the certificate of the server. Without it,
    /// these are the public authorities that `reqwest` knows.
    pub fn from_pem(cert: &[u8], key: &[u8], ca: Option<&[u8]>) -> Result<Self> {
        let invalid = |error: reqwest::Error| {
            let reason = error
                .source()
                .map_or(error.to_string(), ToString::to_string);
            HsmError::validation(format!("invalid certificate or key: {reason}"))
        };
        let identity = Identity::from_pem(&[cert, b"\n", key].concat()).map_err(invalid)?;
        let authorities = ca
            .map(Certificate::from_pem_bundle)
            .transpose()
            .map_err(invalid)?;
        if authorities.as_ref().is_some_and(Vec::is_empty) {
            return Err(HsmError::validation("ca has no certificate in PEM format"));
        }
        let config = Self {
            identity,
            authorities,
        };
        // Find out now whether the key belongs to the certificate.
        config
            .apply(reqwest::Client::builder())
            .build()
            .map_err(invalid)?;
        Ok(config)
    }

    pub(crate) fn apply(&self, client: ClientBuilder) -> ClientBuilder {
        // Without TLS, the certificate would prove nothing.
        let mut client = client
            .use_rustls_tls()
            .https_only(true)
            .identity(self.identity.clone());
        if let Some(authorities) = &self.authorities {
            client = client.tls_built_in_root_certs(false);
            for authority in authorities {
                client = client.add_root_certificate(authority.clone());
            }
        }
        client
    }
}

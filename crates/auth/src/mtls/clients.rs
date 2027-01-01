//! Clients that sign in with a certificate.
//!
//! A certificate only says who a client is. What the client may do is in the
//! [`ClientList`], which belongs to the settings of the server.

use crate::error::{AuthError, Result};
use crate::mtls::cert_validator::CertFingerprint;
use crate::mtls::ClientIdentity;
use crate::rbac::Role;
use hsm_time::Timestamp;
use serde::Deserialize;
use std::collections::HashMap;
use x509_parser::prelude::*;

/// The longest name of a namespace, in bytes. A folder can't have a longer one.
const MAX_NAMESPACE_SIZE: usize = 255;

/// The certificate of a client.
///
/// This only reads the certificate. Whoever accepts the connection of the client has to
/// check that a trusted authority issued it, and that the client has its private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificate {
    /// The common name (CN), or `None` if the certificate doesn't have exactly one
    pub common_name: Option<String>,

    /// The organization (O)
    pub organization: Option<String>,

    /// The serial number, in hexadecimal digits
    pub serial_number: String,

    /// The last moment at which the certificate is valid
    pub expires_at: Timestamp,

    /// Differs from that of every other certificate, also if the name is the same
    pub fingerprint: CertFingerprint,
}

impl ClientCertificate {
    /// Read a certificate in the DER format.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let (_, certificate) = X509Certificate::from_der(der).map_err(|e| {
            AuthError::CertificateParsingError(format!("DER parsing failed: {}", e))
        })?;
        let subject = certificate.subject();
        let text = |name: &AttributeTypeAndValue| name.as_str().ok().map(str::to_string);
        let mut common_names = subject.iter_common_name();
        let common_name = match (common_names.next(), common_names.next()) {
            (Some(name), None) => text(name),
            _ => None,
        };
        let organization = subject.iter_organization().next().and_then(text);
        let not_after = certificate.validity().not_after.timestamp();
        Ok(Self {
            common_name,
            organization,
            serial_number: certificate.serial.to_str_radix(16),
            expires_at: Timestamp::from_unix_seconds(not_after).ok_or_else(|| {
                AuthError::CertificateParsingError("unsupported end of validity".to_string())
            })?,
            fingerprint: CertFingerprint::from_der(der),
        })
    }
}

/// The clients that may sign in with a certificate, and what each of them may do.
///
/// In the settings, each client has an entry with the common name in its certificate, its
/// namespace and its roles:
///
/// ```
/// use hsm_auth::{ClientList, Role};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let clients: ClientList = serde_json::from_str(
///     r#"{ "client": [
///         { "common_name": "payment-service", "namespace": "production", "roles": ["operator"] }
///     ] }"#,
/// )?;
/// assert_eq!(clients.len(), 1);
/// # Ok(())
/// # }
/// ```
///
/// A list with a mistake is refused as a whole, so that no client has other rights than
/// intended.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(try_from = "Entries")]
pub struct ClientList(HashMap<String, Rights>);

/// What a client may do
#[derive(Debug, Clone)]
struct Rights {
    namespace: String,
    roles: Vec<Role>,
}

/// A [`ClientList`] as it is written
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entries {
    #[serde(default)]
    client: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    common_name: String,
    namespace: String,
    roles: Vec<String>,
}

impl ClientList {
    /// Find out who the owner of a certificate is.
    ///
    /// # Errors
    ///
    /// Fails if the certificate has expired or doesn't have exactly one common name, or if
    /// no client in the list has exactly this name.
    pub fn identify(&self, certificate: &ClientCertificate) -> Result<ClientIdentity> {
        if certificate.expires_at < Timestamp::now() {
            return Err(AuthError::CertificateExpired);
        }
        let name = certificate.common_name.as_deref().ok_or_else(|| {
            AuthError::InvalidCertificate("it doesn't have exactly one common name".to_string())
        })?;
        let rights = self
            .0
            .get(name)
            .ok_or_else(|| AuthError::Unauthorized("the client is not in the list".to_string()))?;
        Ok(ClientIdentity::new(
            name.to_string(),
            certificate.organization.clone(),
            rights.namespace.clone(),
            rights.roles.clone(),
            certificate.serial_number.clone(),
        ))
    }

    /// The number of clients
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is no client
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl TryFrom<Entries> for ClientList {
    type Error = String;

    fn try_from(entries: Entries) -> std::result::Result<Self, String> {
        let mut clients = HashMap::new();
        for entry in entries.client {
            let name = entry.common_name;
            if name.is_empty() {
                return Err("a client has an empty common name".to_string());
            }
            if !is_namespace(&entry.namespace) {
                return Err(format!(
                    "client {name:?}: a namespace has 1 to {MAX_NAMESPACE_SIZE} letters (a to z, \
                     A to Z), digits, hyphens or underscores, not {:?}",
                    entry.namespace
                ));
            }
            if entry.roles.is_empty() {
                return Err(format!("client {name:?} has no role"));
            }
            let roles = entry.roles.iter().map(|role| {
                role.parse()
                    .map_err(|e| format!("client {name:?}: {e} ({})", known_roles()))
            });
            let rights = Rights {
                namespace: entry.namespace,
                roles: roles.collect::<std::result::Result<_, _>>()?,
            };
            if clients.insert(name.clone(), rights).is_some() {
                return Err(format!("client {name:?} is in the list twice"));
            }
        }
        Ok(Self(clients))
    }
}

/// Whether the storage can have a folder with this name for the keys of a namespace
fn is_namespace(name: &str) -> bool {
    (1..=MAX_NAMESPACE_SIZE).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn known_roles() -> String {
    let names: Vec<_> = Role::all().iter().map(Role::as_str).collect();
    format!("the roles are {}", names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hsm_time::Duration;
    use rcgen::{CertificateParams, DistinguishedName, DnType, DnValue, KeyPair};
    use serde_json::{json, Value};

    /// The certificate with these names in its subject
    fn certificate(subject: &[(DnType, DnValue)]) -> ClientCertificate {
        let mut names = DistinguishedName::new();
        for (kind, value) in subject {
            names.push(kind.clone(), value.clone());
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = names;
        params.serial_number = Some(0x1f2e_u64.into());
        params.not_after = rcgen::date_time_ymd(2100, 2, 3);
        let certificate = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        ClientCertificate::from_der(certificate.der()).unwrap()
    }

    fn named(common_name: &str) -> ClientCertificate {
        certificate(&[(DnType::CommonName, common_name.into())])
    }

    fn list(clients: Value) -> std::result::Result<ClientList, String> {
        serde_json::from_value(json!({ "client": clients })).map_err(|e| e.to_string())
    }

    fn client(common_name: &str, namespace: &str, roles: &[&str]) -> Value {
        json!({ "common_name": common_name, "namespace": namespace, "roles": roles })
    }

    #[test]
    fn a_certificate_says_who_its_owner_is() {
        let first = certificate(&[
            (DnType::OrganizationName, "Example".into()),
            (DnType::CommonName, "payment-service".into()),
        ]);
        assert_eq!(first.common_name.as_deref(), Some("payment-service"));
        assert_eq!(first.organization.as_deref(), Some("Example"));
        assert_eq!(first.serial_number, "1f2e");
        assert_eq!(first.expires_at.to_rfc3339(), "2100-02-03T00:00:00+00:00");
        assert_ne!(first.fingerprint, named("payment-service").fingerprint);

        assert!(ClientCertificate::from_der(b"not a certificate").is_err());
    }

    #[test]
    fn only_the_list_gives_rights() {
        let clients = list(json!([
            client("payment-service", "production", &["operator"]),
            client("Security Team", "production", &["auditor", "user"]),
            client("admin", "staging", &["user"]),
        ]))
        .unwrap();
        assert_eq!(clients.len(), 3);

        let mut certificate = certificate(&[
            (DnType::CommonName, "payment-service".into()),
            (DnType::OrganizationName, "admins".into()),
            (DnType::OrganizationalUnitName, "staging".into()),
        ]);
        let identity = clients.identify(&certificate).unwrap();
        assert_eq!(identity.common_name, "payment-service");
        assert_eq!(identity.namespace, "production");
        assert_eq!(identity.roles, [Role::Operator]);
        assert_eq!(identity.organization.as_deref(), Some("admins"));
        assert_eq!(identity.serial_number, "1f2e");

        let team = clients.identify(&named("Security Team")).unwrap();
        assert_eq!(team.roles, [Role::Auditor, Role::User]);
        let admin = clients.identify(&named("admin")).unwrap();
        assert_eq!(admin.roles, [Role::User], "the name is not a role");

        certificate.expires_at = Timestamp::now() - Duration::seconds(1);
        let result = clients.identify(&certificate);
        assert!(matches!(result, Err(AuthError::CertificateExpired)));
    }

    #[test]
    fn a_client_needs_exactly_the_name_in_the_list() {
        let clients = list(json!([client("service-a", "production", &["admin"])])).unwrap();
        for name in [
            "service-b",
            "service-admin",
            "service-a.example.com",
            "service",
            "Service-A",
            " service-a",
            "service-a ",
            "service-a\0",
            "service\u{2010}a",
            "",
        ] {
            let result = clients.identify(&named(name));
            assert!(
                matches!(result, Err(AuthError::Unauthorized(_))),
                "{name:?}"
            );
        }
        assert!(ClientList::default().identify(&named("service-a")).is_err());
    }

    #[test]
    fn a_certificate_needs_exactly_one_common_name() {
        let clients = list(json!([client("service-a", "production", &["admin"])])).unwrap();
        let organization = (DnType::OrganizationName, DnValue::from("service-a"));
        let name = |name: &str| (DnType::CommonName, DnValue::from(name));
        // The library for the tests only allows a second one in this way.
        let second = |name: &str| (DnType::CustomDnType(vec![2, 5, 4, 3]), name.into());
        let unreadable = DnValue::BmpString("service-a".try_into().unwrap());
        for subject in [
            vec![],
            vec![organization],
            vec![(DnType::CommonName, unreadable)],
            vec![name("service-a"), second("service-b")],
            vec![name("service-b"), second("service-a")],
            vec![name("service-a"), second("service-a")],
        ] {
            let certificate = certificate(&subject);
            assert_eq!(certificate.common_name, None);
            let result = clients.identify(&certificate);
            assert!(matches!(result, Err(AuthError::InvalidCertificate(_))));
        }
    }

    #[test]
    fn a_list_with_a_mistake_is_refused() {
        let unknown_field = json!([{
            "common_name": "a", "namespace": "n", "roles": ["user"], "role": "admin"
        }]);
        for (clients, message) in [
            (
                json!([client("a", "n", &["user"]), client("a", "m", &["admin"])]),
                "client \"a\" is in the list twice",
            ),
            (json!([client("", "n", &["user"])]), "an empty common name"),
            (json!([client("a", "n", &[])]), "client \"a\" has no role"),
            (
                json!([client("a", "n", &["user", "root"])]),
                "client \"a\": invalid role: root (the roles are admin, operator, user, auditor)",
            ),
            (
                json!([{ "common_name": "a", "roles": ["user"] }]),
                "missing field `namespace`",
            ),
            (
                json!([{ "common_name": "a", "namespace": "n" }]),
                "missing field `roles`",
            ),
            (
                json!([{ "namespace": "n", "roles": ["user"] }]),
                "missing field `common_name`",
            ),
            (unknown_field, "unknown field `role`"),
        ] {
            let error = list(clients).unwrap_err();
            assert!(error.contains(message), "{error}");
        }
        let error = serde_json::from_value::<ClientList>(json!({ "clients": [] })).unwrap_err();
        assert!(
            error.to_string().contains("unknown field `clients`"),
            "{error}"
        );
        assert!(list(json!([])).unwrap().is_empty());
    }

    #[test]
    fn a_namespace_is_the_name_of_a_folder() {
        let with = |namespace: &str| list(json!([client("a", namespace, &["user"])]));
        let longest = "x".repeat(MAX_NAMESPACE_SIZE);
        for namespace in ["production", "Team_7-eu", longest.as_str()] {
            assert!(with(namespace).is_ok(), "{namespace:?}");
        }
        let too_long = "x".repeat(MAX_NAMESPACE_SIZE + 1);
        for namespace in [
            "",
            ".",
            "..",
            "a.b",
            "a/b",
            "../a",
            "a\\b",
            "a b",
            "a\0",
            "é",
            too_long.as_str(),
        ] {
            let error = with(namespace).unwrap_err();
            assert!(error.contains("client \"a\": a namespace has"), "{error}");
        }
    }
}

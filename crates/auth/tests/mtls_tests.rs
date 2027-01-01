//! Clients that authenticate with certificates of a real authority

use hsm_auth::{AuthError, AuthService, ClientList, Role};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair,
};
use serde_json::json;

fn params(subject: &[(DnType, &str)]) -> CertificateParams {
    let mut names = DistinguishedName::new();
    for (kind, value) in subject {
        names.push(kind.clone(), *value);
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = names;
    params
}

struct Authority {
    params: CertificateParams,
    key: KeyPair,
}

impl Authority {
    fn new() -> Self {
        let mut params = params(&[(DnType::CommonName, "Test CA")]);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        Self { params, key }
    }

    /// A service that trusts this authority and has these clients
    fn service(&self, clients: serde_json::Value) -> AuthService {
        let authority = self.params.self_signed(&self.key).unwrap().pem();
        let key = KeyPair::generate().unwrap();
        let server = params(&[]).self_signed(&key).unwrap().pem();
        let clients: ClientList = serde_json::from_value(json!({ "client": clients })).unwrap();
        let (authority, server, key) =
            (authority.as_bytes(), server.as_bytes(), key.serialize_pem());
        AuthService::new(authority, server, key.as_bytes(), clients, 3600).unwrap()
    }

    fn issue(&self, params: &CertificateParams) -> Vec<u8> {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let key = KeyPair::generate().unwrap();
        params.signed_by(&key, &issuer).unwrap().der().to_vec()
    }
}

/// Whatever else is in a certificate, the rights of the client only come from the list.
#[test]
fn only_the_list_gives_rights() {
    let authority = Authority::new();
    let service = authority.service(json!([
        { "common_name": "admin-service", "namespace": "production", "roles": ["user"] }
    ]));
    let mut params = params(&[
        (DnType::CommonName, "admin-service"),
        (DnType::OrganizationName, "admins"),
        (DnType::OrganizationalUnitName, "staging"),
    ]);
    let roles = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 99999, 1], b"admin".to_vec());
    params.custom_extensions = vec![roles];

    let certificate = authority.issue(&params);
    let session = service.authenticate_and_create_session(&certificate);
    let identity = session.unwrap().session.identity;
    assert_eq!(identity.common_name, "admin-service");
    assert_eq!(identity.namespace, "production");
    assert_eq!(identity.roles, [Role::User]);

    params
        .distinguished_name
        .push(DnType::CommonName, "other-admin");
    let certificate = authority.issue(&params);
    let result = service.authenticator().authenticate(&certificate);
    assert!(matches!(result, Err(AuthError::Unauthorized(_))));
}

/// The name of a client in the list is worthless if another authority confirms it.
#[test]
fn a_certificate_of_another_authority_is_refused() {
    let authority = Authority::new();
    let clients = json!([{ "common_name": "service-a", "namespace": "n", "roles": ["admin"] }]);
    let authenticator = authority.service(clients).authenticator();
    let params = params(&[(DnType::CommonName, "service-a")]);

    assert!(authenticator
        .authenticate(&authority.issue(&params))
        .is_ok());
    for certificate in [
        Authority::new().issue(&params),
        params
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap()
            .der()
            .to_vec(),
    ] {
        assert!(authenticator.authenticate(&certificate).is_err());
    }
}

//! OIDC claims processing

use super::provider::OidcProviderConfig;
use crate::{mtls::ClientIdentity, rbac::Role};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Standard OIDC claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    /// Subject (unique user identifier)
    pub sub: String,
    /// Issuer
    pub iss: Option<String>,
    /// Audience
    pub aud: Option<serde_json::Value>,
    /// Expiration time
    pub exp: Option<i64>,
    /// Issued at
    pub iat: Option<i64>,
    /// Not before
    pub nbf: Option<i64>,
    /// JWT ID
    pub jti: Option<String>,
    /// Name
    pub name: Option<String>,
    /// Email
    pub email: Option<String>,
    /// Email verified
    pub email_verified: Option<bool>,
    /// Groups/roles
    pub groups: Option<Vec<String>>,
    /// Custom claims
    #[serde(flatten)]
    pub custom: HashMap<String, serde_json::Value>,
}

impl OidcClaims {
    /// Get a custom claim value
    pub fn get_claim(&self, name: &str) -> Option<&serde_json::Value> {
        self.custom.get(name)
    }

    /// Get a claim as string
    pub fn get_string_claim(&self, name: &str) -> Option<String> {
        self.custom
            .get(name)
            .and_then(|v| v.as_str())
            .map(String::from)
    }

    /// Get a claim as string array
    pub fn get_string_array_claim(&self, name: &str) -> Option<Vec<String>> {
        self.custom.get(name).and_then(|v| {
            v.as_array().map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
        })
    }

    /// Check if token is expired
    pub fn is_expired(&self) -> bool {
        if let Some(exp) = self.exp {
            let now = hsm_time::Timestamp::now().unix_seconds();
            now > exp
        } else {
            false // No exp claim means not expired
        }
    }

    /// Check if token is valid (not expired, not before nbf)
    pub fn is_valid(&self) -> bool {
        let now = hsm_time::Timestamp::now().unix_seconds();

        // Check expiration
        if let Some(exp) = self.exp {
            if now > exp {
                return false;
            }
        }

        // Check not before
        if let Some(nbf) = self.nbf {
            if now < nbf {
                return false;
            }
        }

        true
    }

    /// Get audience(s) as a vector
    pub fn audiences(&self) -> Vec<String> {
        match &self.aud {
            Some(serde_json::Value::String(s)) => vec![s.clone()],
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => vec![],
        }
    }
}

/// Claims mapper for converting OIDC claims to HSM identity
///
/// A person gets the roles that [`with_role_mapping`](Self::with_role_mapping) names for the
/// values of the roles claim. A value has to be exactly the same: `hsm-admins` doesn't make
/// anyone in `hsm-admins-test` an admin. People without such a value have no role, so they may
/// do nothing.
pub struct ClaimsMapper {
    /// Provider configuration
    config: OidcProviderConfig,
    /// Role mappings (claim value -> HSM role)
    role_mappings: HashMap<String, Role>,
    /// Role of people without a mapped value, if they get one
    default_role: Option<Role>,
    /// Default namespace
    default_namespace: String,
}

impl ClaimsMapper {
    /// Create a new claims mapper
    pub fn new(config: OidcProviderConfig) -> Self {
        Self {
            config,
            role_mappings: HashMap::new(),
            default_role: None,
            default_namespace: "default".to_string(),
        }
    }

    /// Add a role mapping
    pub fn with_role_mapping(mut self, claim_value: &str, role: Role) -> Self {
        self.role_mappings.insert(claim_value.to_string(), role);
        self
    }

    /// Set the role of everyone who signs in without a mapped value
    pub fn with_default_role(mut self, role: Role) -> Self {
        self.default_role = Some(role);
        self
    }

    /// Set default namespace
    pub fn with_default_namespace(mut self, namespace: &str) -> Self {
        self.default_namespace = namespace.to_string();
        self
    }

    /// Map OIDC claims to HSM ClientIdentity
    pub fn map_to_identity(&self, claims: &OidcClaims) -> ClientIdentity {
        // Get common name (subject or name)
        let common_name = claims.name.clone().unwrap_or_else(|| claims.sub.clone());

        // Get organization (from issuer)
        let organization = claims.iss.clone();

        // Get namespace from custom claim
        let namespace = self
            .config
            .namespace_claim
            .as_ref()
            .and_then(|claim| claims.get_string_claim(claim))
            .unwrap_or_else(|| self.default_namespace.clone());

        // Get roles from claims
        let roles = self.map_roles(claims);

        // Use subject as certificate serial (for compatibility)
        let cert_serial = claims.sub.clone();

        ClientIdentity::new(common_name, organization, namespace, roles, cert_serial)
    }

    /// Map claim values to HSM roles
    fn map_roles(&self, claims: &OidcClaims) -> Vec<Role> {
        let values = match self.config.roles_claim.as_deref() {
            None | Some("groups") => claims.groups.clone(),
            Some(claim) => claims.get_string_array_claim(claim),
        };
        let values = values.unwrap_or_default();
        let mut roles: Vec<Role> = values
            .iter()
            .filter_map(|value| self.role_mappings.get(value).copied())
            .collect();

        if roles.is_empty() {
            roles.extend(self.default_role);
        }

        // Deduplicate
        roles.sort();
        roles.dedup();

        roles
    }

    /// Validate required claims
    pub fn validate_required_claims(&self, claims: &OidcClaims) -> Result<(), String> {
        for required in &self.config.required_claims {
            match required.as_str() {
                "sub" if claims.sub.is_empty() => {
                    return Err("Missing required claim: sub".to_string());
                }
                "email" if claims.email.is_none() => {
                    return Err("Missing required claim: email".to_string());
                }
                "name" if claims.name.is_none() => {
                    return Err("Missing required claim: name".to_string());
                }
                claim => {
                    if claims.get_claim(claim).is_none() {
                        return Err(format!("Missing required claim: {}", claim));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate audience
    pub fn validate_audience(&self, claims: &OidcClaims) -> bool {
        let token_audiences = claims.audiences();
        self.config
            .audiences
            .iter()
            .any(|expected| token_audiences.contains(expected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::{Permission, RbacPolicy};

    fn create_test_claims() -> OidcClaims {
        OidcClaims {
            sub: "user123".to_string(),
            iss: Some("https://example.com".to_string()),
            aud: Some(serde_json::Value::String("client-id".to_string())),
            exp: Some(hsm_time::Timestamp::now().unix_seconds() + 3600),
            iat: Some(hsm_time::Timestamp::now().unix_seconds()),
            nbf: None,
            jti: Some("jwt-id-123".to_string()),
            name: Some("John Doe".to_string()),
            email: Some("john@example.com".to_string()),
            email_verified: Some(true),
            groups: Some(vec!["admin".to_string(), "users".to_string()]),
            custom: HashMap::new(),
        }
    }

    #[test]
    fn test_claims_validity() {
        let claims = create_test_claims();
        assert!(claims.is_valid());
        assert!(!claims.is_expired());
    }

    #[test]
    fn test_expired_claims() {
        let mut claims = create_test_claims();
        claims.exp = Some(hsm_time::Timestamp::now().unix_seconds() - 100);
        assert!(!claims.is_valid());
        assert!(claims.is_expired());
    }

    #[test]
    fn test_claims_mapper() {
        let config = OidcProviderConfig::generic("https://example.com", "client-id")
            .with_roles_claim("groups");
        let mapper = ClaimsMapper::new(config)
            .with_role_mapping("admin", Role::Admin)
            .with_role_mapping("users", Role::User);

        let claims = create_test_claims();
        let identity = mapper.map_to_identity(&claims);

        assert_eq!(identity.common_name, "John Doe");
        assert!(identity.roles.contains(&Role::Admin));
    }

    /// The roles of a person in these groups, if `hsm-admins` are admins
    fn roles_of(mapper: ClaimsMapper, groups: &[&str]) -> Vec<Role> {
        let mut claims = create_test_claims();
        claims.groups = Some(groups.iter().map(ToString::to_string).collect());
        let mapper = mapper.with_role_mapping("hsm-admins", Role::Admin);
        mapper.map_to_identity(&claims).roles
    }

    fn mapper() -> ClaimsMapper {
        ClaimsMapper::new(OidcProviderConfig::generic(
            "https://example.com",
            "client-id",
        ))
    }

    #[test]
    fn only_a_mapped_group_gives_a_role() {
        assert_eq!(roles_of(mapper(), &["staff", "hsm-admins"]), [Role::Admin]);
        for group in [
            "admin",
            "HSM-Admins",
            "hsm-admins-eu",
            " hsm-admins",
            "not-an-administrator",
            "operator",
            "auditor",
            "users",
        ] {
            assert_eq!(roles_of(mapper(), &[group]), [], "{group}");
        }
        assert_eq!(roles_of(mapper(), &[]), []);
    }

    #[test]
    fn only_the_configured_claim_gives_roles() {
        let config = OidcProviderConfig::generic("https://example.com", "client-id");
        let config = config.with_roles_claim("hsm_roles");
        let mapper = ClaimsMapper::new(config).with_role_mapping("hsm-admins", Role::Admin);
        let mut claims = create_test_claims();
        claims.groups = Some(vec!["hsm-admins".to_string()]);
        assert_eq!(mapper.map_to_identity(&claims).roles, []);

        let roles = serde_json::json!(["hsm-admins"]);
        claims.custom.insert("hsm_roles".to_string(), roles);
        assert_eq!(mapper.map_to_identity(&claims).roles, [Role::Admin]);
    }

    #[test]
    fn people_without_a_role_may_do_nothing() {
        let mut claims = create_test_claims();
        claims.groups = None;
        let identity = mapper().map_to_identity(&claims);
        assert!(identity.validate().is_err());
        for permission in Permission::all() {
            let policy = RbacPolicy::new();
            assert!(policy.require_any(&identity.roles, &permission).is_err());
        }

        let mapper = mapper().with_default_role(Role::Auditor);
        assert_eq!(mapper.map_to_identity(&claims).roles, [Role::Auditor]);
    }

    #[test]
    fn test_audience_validation() {
        let config = OidcProviderConfig::generic("https://example.com", "client-id");
        let mapper = ClaimsMapper::new(config);

        let claims = create_test_claims();
        assert!(mapper.validate_audience(&claims));
    }

    #[test]
    fn test_multiple_audiences() {
        let claims = OidcClaims {
            sub: "user123".to_string(),
            iss: None,
            aud: Some(serde_json::json!(["client-id", "other-client"])),
            exp: None,
            iat: None,
            nbf: None,
            jti: None,
            name: None,
            email: None,
            email_verified: None,
            groups: None,
            custom: HashMap::new(),
        };

        let auds = claims.audiences();
        assert_eq!(auds.len(), 2);
        assert!(auds.contains(&"client-id".to_string()));
    }
}

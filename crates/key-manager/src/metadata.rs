use super::key::{KeyId, KeyState, KeyType, KeyUsagePolicy};
use hsm_time::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Key metadata (everything except the secret key material)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub id: KeyId,
    pub key_type: KeyType,
    pub public_material: Option<Vec<u8>>, // None for symmetric keys
    pub state: KeyState,
    pub namespace: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub policy: KeyUsagePolicy,
    pub version: u32,
    pub previous_version: Option<KeyId>,
    pub operation_count: u64,
    pub labels: HashMap<String, String>,
}

impl KeyMetadata {
    pub fn from_key(key: &super::key::Key) -> Self {
        Self {
            id: key.id,
            key_type: key.key_type,
            public_material: key.public_material.clone(),
            state: key.state,
            namespace: key.namespace.clone(),
            created_at: key.created_at,
            updated_at: Timestamp::now(),
            policy: key.policy.clone(),
            version: key.version,
            previous_version: key.previous_version,
            operation_count: key.operation_count,
            labels: HashMap::new(),
        }
    }
}

/// Filter for querying keys
#[derive(Debug, Clone, Default)]
pub struct KeyFilter {
    pub key_type: Option<KeyType>,
    pub state: Option<KeyState>,
    pub labels: HashMap<String, String>,
}

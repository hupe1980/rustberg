//! API key storage and management.
//!
//! This module provides the storage layer for API keys including
//! an in-memory implementation suitable for development and testing.
//!
//! # Security Model
//!
//! API keys are stored with:
//! - A **key prefix** (first 8 chars of key material) for O(1) lookup
//! - A **SHA-256 hash** of the full key for verification
//!
//! This design provides:
//! - Fast lookup without full table scans
//! - The plaintext key is never stored, so a dump of this state grants nothing
//! - Resistance to timing attacks (constant-time verification)

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Represents an API key with associated metadata.
///
/// Note: Custom Debug implementation redacts `key_hash` for security.
#[derive(Clone, Serialize, Deserialize)]
pub struct ApiKey {
    /// Unique identifier for this API key.
    pub id: Uuid,

    /// Human-readable name for this key.
    pub name: String,

    /// First 8 characters of the key material (after `rb_` prefix).
    /// Used for fast O(1) lookup before hash verification.
    pub key_prefix: String,

    /// SHA-256 of the full API key; see [`hash_api_key`].
    pub key_hash: String,

    /// Tenant this key belongs to.
    pub tenant_id: String,

    /// Roles granted to this key.
    pub roles: Vec<String>,

    /// Purposes this key acts for, which policy reads as `context.purpose`.
    #[serde(default)]
    pub purposes: Vec<String>,

    /// Whether this key is enabled.
    pub enabled: bool,

    /// When this key was created.
    pub created_at: DateTime<Utc>,

    /// When this key expires (None = never).
    pub expires_at: Option<DateTime<Utc>>,

    /// Description/notes about this key.
    pub description: Option<String>,
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("key_prefix", &self.key_prefix)
            .field("key_hash", &"[REDACTED]")
            .field("tenant_id", &self.tenant_id)
            .field("roles", &self.roles)
            .field("purposes", &self.purposes)
            .field("enabled", &self.enabled)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("description", &self.description)
            .finish()
    }
}

impl ApiKey {
    /// Checks if this key has expired.
    pub fn is_expired(&self) -> bool {
        self.expires_at.map(|exp| Utc::now() > exp).unwrap_or(false)
    }
}

/// Length of the key prefix used for lookup (chars after `rb_`).
const KEY_PREFIX_LEN: usize = 8;

/// Extracts the prefix from an API key for lookup.
///
/// The prefix is the first 8 characters after the `rb_` prefix.
pub fn extract_key_prefix(key: &str) -> Option<String> {
    if key.starts_with("rb_") && key.len() >= 3 + KEY_PREFIX_LEN {
        Some(key[3..3 + KEY_PREFIX_LEN].to_string())
    } else {
        None
    }
}

/// Builder for creating API keys.
#[derive(Debug, Default)]
pub struct ApiKeyBuilder {
    name: String,
    tenant_id: String,
    roles: Vec<String>,
    purposes: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
    description: Option<String>,
}

impl ApiKeyBuilder {
    /// Creates a new builder with required fields.
    pub fn new(name: impl Into<String>, tenant_id: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            tenant_id: tenant_id.into(),
            roles: Vec::new(),
            purposes: Vec::new(),
            expires_at: None,
            description: None,
        }
    }

    /// Adds a role to the key.
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.push(role.into());
        self
    }

    /// Adds multiple roles to the key.
    pub fn with_roles(mut self, roles: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.roles.extend(roles.into_iter().map(|r| r.into()));
        self
    }

    /// Sets the purposes the key acts for.
    pub fn with_purposes(mut self, purposes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.purposes.extend(purposes.into_iter().map(Into::into));
        self
    }

    /// Sets the expiration time.
    pub fn expires_at(mut self, expires_at: DateTime<Utc>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Sets the description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Builds the API key and returns both the key object and the plaintext key.
    ///
    /// The plaintext is returned in a [`Zeroizing`] wrapper: it is a live
    /// credential, so it is wiped from memory when the caller drops it rather
    /// than left in freed heap. Show it once; it cannot be recovered afterwards.
    ///
    /// See [`hash_api_key`] for the hashing choice.
    pub fn build(self) -> (ApiKey, Zeroizing<String>) {
        let plaintext_key = Zeroizing::new(generate_api_key());
        let key_prefix =
            extract_key_prefix(&plaintext_key).expect("Generated key should have valid prefix");
        let key_hash = hash_api_key(&plaintext_key);

        let api_key = ApiKey {
            id: Uuid::new_v4(),
            name: self.name,
            key_prefix,
            key_hash,
            tenant_id: self.tenant_id,
            roles: self.roles,
            purposes: self.purposes,
            enabled: true,
            created_at: Utc::now(),
            expires_at: self.expires_at,
            description: self.description,
        };

        (api_key, plaintext_key)
    }

    /// Builds the API key from an existing plaintext key.
    ///
    /// Useful for testing or importing keys.
    pub fn build_with_key(self, plaintext_key: &str) -> ApiKey {
        let key_prefix = extract_key_prefix(plaintext_key)
            .unwrap_or_else(|| plaintext_key[..8.min(plaintext_key.len())].to_string());
        let key_hash = hash_api_key(plaintext_key);

        ApiKey {
            id: Uuid::new_v4(),
            name: self.name,
            key_prefix,
            key_hash,
            tenant_id: self.tenant_id,
            roles: self.roles,
            purposes: self.purposes,
            enabled: true,
            created_at: Utc::now(),
            expires_at: self.expires_at,
            description: self.description,
        }
    }
}

/// Generates a secure random API key.
///
/// Format: `rb_` prefix followed by 32 random bytes encoded as base64.
fn generate_api_key() -> String {
    use rand::RngCore;

    let mut key_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut key_bytes);

    format!("rb_{}", base64_encode(&key_bytes))
}

/// Base64 URL-safe encoding without padding.
fn base64_encode(bytes: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Hashes an API key for storage.
///
/// # Why SHA-256 and not a password KDF
///
/// A password KDF (Argon2, bcrypt, scrypt) buys work factor against brute force,
/// which matters when the secret is low-entropy — a human-chosen password has
/// perhaps 30 bits, so an attacker holding the hash can enumerate the space and
/// the only defence is making each guess expensive.
///
/// An API key here is 32 bytes from the OS CSPRNG: **256 bits of uniform
/// entropy**. There is no space to enumerate. A KDF's work factor multiplies an
/// already-infeasible search by a constant and changes nothing, while the same
/// constant is paid by the server on *every authenticated request*.
///
/// Argon2id at OWASP password parameters (19 MiB, t=2) would cost tens of
/// milliseconds and 19 MiB per request — on the hot path of every catalog call,
/// including the dummy verification run for requests bearing no valid key. That
/// is a memory-hard amplification primitive handed to unauthenticated callers:
/// cheap to send, expensive to answer.
///
/// SHA-256 over a 256-bit random token is the same choice GitHub, Stripe and AWS
/// make for bearer tokens, and it is what the threat model actually calls for.
/// No salt: salting defeats precomputation across a shared, low-entropy input
/// space, and there is no such space here.
pub fn hash_api_key(key: &str) -> String {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(key.as_bytes());
    format!("sha256:{}", hex_encode(&digest))
}

/// Verifies an API key against a stored hash.
///
/// The comparison is constant-time, so a caller cannot learn how much of a
/// guessed key was correct by timing the response.
pub fn verify_api_key(key: &str, hash: &str) -> bool {
    use subtle::ConstantTimeEq;

    let computed = hash_api_key(key);

    // Length is not secret — both sides are fixed-width hex of a fixed-width
    // digest — but the bytes are, so compare them without early exit.
    if computed.len() != hash.len() {
        return false;
    }
    computed.as_bytes().ct_eq(hash.as_bytes()).into()
}

/// Lowercase hex, no dependency on a hex crate for 32 bytes.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;

    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Where [`ApiKeyAuthenticator`](super::ApiKeyAuthenticator) looks up a presented key.
#[async_trait]
pub trait ApiKeyStore: Send + Sync {
    /// The keys whose prefix is `key_prefix`; a prefix may collide.
    async fn get_by_prefix(&self, key_prefix: &str) -> Vec<ApiKey>;
}

// ============================================================================
// InMemoryApiKeyStore
// ============================================================================

/// In-memory implementation of [`ApiKeyStore`], holding the configured keys.
#[derive(Default)]
pub struct InMemoryApiKeyStore {
    /// Keys by prefix. A prefix may collide, so each holds every key with it.
    by_prefix: RwLock<HashMap<String, Vec<ApiKey>>>,
}

impl InMemoryApiKeyStore {
    /// Creates a new empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a store holding `keys`.
    pub fn with_keys(keys: impl IntoIterator<Item = ApiKey>) -> Self {
        let store = Self::new();
        for key in keys {
            store.insert(key);
        }
        store
    }

    /// Adds a key, which is accepted from now on.
    pub fn insert(&self, key: ApiKey) {
        self.by_prefix
            .write()
            .entry(key.key_prefix.clone())
            .or_default()
            .push(key);
    }
}

#[async_trait]
impl ApiKeyStore for InMemoryApiKeyStore {
    async fn get_by_prefix(&self, key_prefix: &str) -> Vec<ApiKey> {
        self.by_prefix
            .read()
            .get(key_prefix)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_api_key_builder() {
        let (key, plaintext) = ApiKeyBuilder::new("test-key", "tenant-1")
            .with_role("admin")
            .with_role("reader")
            .with_description("Test API key")
            .build();

        assert_eq!(key.name, "test-key");
        assert_eq!(key.tenant_id, "tenant-1");
        assert!(key.enabled);
        assert!(!key.is_expired());
        assert!(plaintext.starts_with("rb_"));
        assert_eq!(key.roles, vec!["admin", "reader"]);
    }

    #[test]
    fn test_api_key_expiration() {
        let key = ApiKeyBuilder::new("expired-key", "tenant-1")
            .expires_at(Utc::now() - chrono::Duration::hours(1))
            .build_with_key("test-key");

        assert!(key.is_expired());

        let key = ApiKeyBuilder::new("valid-key", "tenant-1")
            .expires_at(Utc::now() + chrono::Duration::hours(1))
            .build_with_key("rb_test-key-12345");

        assert!(!key.is_expired());
    }

    #[tokio::test]
    async fn test_in_memory_store() {
        let store = InMemoryApiKeyStore::new();

        // Use a proper key format with rb_ prefix for valid prefix extraction
        let test_key = "rb_my-secret-key-12345";
        let key = ApiKeyBuilder::new("test-key", "tenant-1")
            .with_role("admin")
            .build_with_key(test_key);

        let key_prefix = key.key_prefix.clone();

        // Store the key
        store.insert(key.clone());

        // Retrieve by prefix and verify the secret
        let candidates = store.get_by_prefix(&key_prefix).await;
        assert_eq!(candidates.len(), 1);
        let retrieved = candidates
            .into_iter()
            .find(|k| verify_api_key(test_key, &k.key_hash));
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().name, "test-key");
    }

    #[tokio::test]
    async fn test_store_same_prefix_different_keys() {
        // Storing keys that share a prefix is allowed
        // (they have different hashes)
        let store = InMemoryApiKeyStore::new();

        let key1 = ApiKeyBuilder::new("key-1", "tenant-1").build_with_key("rb_same-prefix-key1");
        let key2 = ApiKeyBuilder::new("key-2", "tenant-1").build_with_key("rb_same-prefix-key2");

        // Both keys have the same prefix but different full keys
        assert_eq!(key1.key_prefix, key2.key_prefix);
        assert_ne!(key1.key_hash, key2.key_hash);

        // Both can be stored
        store.insert(key1.clone());
        store.insert(key2.clone());

        // Both can be retrieved by prefix
        let candidates = store.get_by_prefix(&key1.key_prefix).await;
        assert_eq!(candidates.len(), 2);

        // The hash tells them apart
        let found = candidates
            .iter()
            .find(|k| verify_api_key("rb_same-prefix-key1", &k.key_hash));
        assert!(found.is_some());
        assert_eq!(found.unwrap().name, "key-1");
    }
}

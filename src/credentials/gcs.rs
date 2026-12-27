//! GCS credential provider for Google Cloud Storage access.
//!
//! Authenticates with a service account key file and vends OAuth2 access tokens
//! downscoped to one table's prefix.
//!
//! # Two exchanges
//!
//! Google's STS downscopes an OAuth **access token**. `google-cloud-auth` turns a
//! key file into a self-signed JWT instead, which Google's APIs accept as a
//! bearer token and STS does not. So the key signs an assertion, Google's token
//! endpoint trades that for an access token, and STS narrows the token.
//!
//! # Example
//!
//! ```no_run
//! use rustberg::credentials::{GcsCredentialProvider, GcsConfig};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Using service account key file
//! let config = GcsConfig::new()
//!     .with_service_account_key_path("/path/to/service-account.json")
//!     .with_allowed_prefix("gs://my-bucket/");
//!
//! let provider = GcsCredentialProvider::new(config).await?;
//! # Ok(())
//! # }
//! ```

use async_trait::async_trait;
use base64::Engine;
use google_cloud_auth::credentials::service_account::Builder as ServiceAccountBuilder;
use google_cloud_auth::signer::Signer;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use super::provider::{
    StorageCredential, StorageCredentialProvider, StorageCredentialRequest,
    StorageCredentialVendingError,
};

/// The OAuth2 scope of the source token. The access boundary narrows it.
const GCS_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";

/// Where a key file that names no `token_uri` is exchanged.
const TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// How long a source token must still live to be reused. A downscoped token
/// expires with its source, so this is the shortest life a client is handed.
const SOURCE_TOKEN_MARGIN: Duration = Duration::from_secs(1800);

/// GCS credential provider configuration.
#[derive(Debug, Clone, Default)]
pub struct GcsConfig {
    /// Path to the service account JSON key file. Required.
    pub service_account_key_path: Option<String>,

    /// GCS bucket prefixes that this provider can grant access to.
    /// If empty, it vends for nothing.
    pub allowed_prefixes: Vec<String>,
}

impl GcsConfig {
    /// Creates a new GCS config with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the path to the service account key file.
    pub fn with_service_account_key_path(mut self, path: impl Into<String>) -> Self {
        self.service_account_key_path = Some(path.into());
        self
    }

    /// Adds an allowed GCS prefix.
    pub fn with_allowed_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.allowed_prefixes.push(prefix.into());
        self
    }

    /// Sets the allowed GCS prefixes.
    pub fn with_allowed_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.allowed_prefixes = prefixes;
        self
    }
}

/// The fields of a service account key file the token exchange needs.
#[derive(serde::Deserialize)]
struct KeyFile {
    client_email: String,
    private_key_id: String,
    #[serde(default = "default_token_uri")]
    token_uri: String,
}

fn default_token_uri() -> String {
    TOKEN_URI.to_string()
}

impl KeyFile {
    /// The unsigned part of the assertion, issued at `now` (Unix seconds).
    fn assertion(&self, now: i64) -> String {
        let encode = |part: serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part.to_string())
        };
        let header = serde_json::json!({
            "alg": "RS256", "typ": "JWT", "kid": self.private_key_id
        });
        let claims = serde_json::json!({
            "iss": self.client_email,
            "scope": GCS_SCOPE,
            "aud": self.token_uri,
            "iat": now,
            "exp": now + 3600,
        });
        format!("{}.{}", encode(header), encode(claims))
    }
}

/// The account's own access token, and when Google says it expires.
struct SourceToken {
    token: String,
    expires_at: Instant,
}

impl SourceToken {
    fn is_reusable(&self, now: Instant) -> bool {
        self.expires_at > now + SOURCE_TOKEN_MARGIN
    }

    /// The expiry on the wall clock, in milliseconds. A downscoped token ends
    /// with the one it was derived from.
    fn expires_at_ms(&self) -> i64 {
        let left = self.expires_at.saturating_duration_since(Instant::now());
        chrono::Utc::now().timestamp_millis() + left.as_millis() as i64
    }
}

/// Trades a signed assertion for an access token.
async fn exchange_assertion(
    http: &reqwest::Client,
    token_uri: &str,
    assertion: &str,
) -> Result<SourceToken, StorageCredentialVendingError> {
    #[derive(serde::Deserialize)]
    struct TokenResponse {
        access_token: String,
        expires_in: u64,
    }

    // Before the request, so the token is never believed to outlive its expiry.
    let asked = Instant::now();
    let response = http
        .post(token_uri)
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", assertion),
        ])
        .send()
        .await
        .map_err(|e| {
            StorageCredentialVendingError::GcsError(format!("Token request failed: {e}"))
        })?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(StorageCredentialVendingError::GcsError(format!(
            "Google refused the service account with {status}: {body}"
        )));
    }

    let response: TokenResponse = response.json().await.map_err(|e| {
        StorageCredentialVendingError::GcsError(format!("Malformed token response: {e}"))
    })?;
    Ok(SourceToken {
        token: response.access_token,
        expires_at: asked + Duration::from_secs(response.expires_in),
    })
}

/// GCS credential provider.
///
/// Vends OAuth2 access tokens bounded to one table. The account's own token is
/// cached and refreshed before it expires; it never leaves this process.
pub struct GcsCredentialProvider {
    config: GcsConfig,
    key: KeyFile,
    /// Signs with the key file's private key, locally.
    signer: Signer,
    /// Only ever the *input* to downscoping — the token handed to a client is
    /// derived per request and never cached.
    source_token: Mutex<Option<SourceToken>>,
    /// Client for both exchanges.
    http: reqwest::Client,
}

impl std::fmt::Debug for GcsCredentialProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsCredentialProvider")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Escapes a value going inside a single-quoted CEL string literal.
///
/// # Why this is the difference between a scoped token and a whole bucket
///
/// The availability condition below is a **CEL expression**, assembled as text,
/// and the prefix spliced into it ends with the table's *name*. A name may be
/// any Unicode outside general category `C`
/// (`names`), which includes the apostrophe that closes the
/// literal.
///
/// A table named `x') || true || ('` therefore produces
///
/// ```text
/// resource.name.startsWith('…/objects/db/x') || true || ('/')
/// ```
///
/// which is `true` for every object in the bucket. The boundary that exists to
/// narrow the token would hand out the whole bucket instead, to anyone able to
/// create a table — and the downscoping exchange would report success.
///
/// CEL string literals take C-style escapes, so a backslash and an apostrophe
/// are all that has to be neutralised. The backslash goes first, or the one this
/// inserts would be escaped again.
fn escape_cel_literal(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

impl GcsCredentialProvider {
    /// Creates a new GCS credential provider.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use rustberg::credentials::{GcsCredentialProvider, GcsConfig};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Using service account key file
    /// // The prefixes are the provider's whole scope: it vends for these and
    /// // nothing else, and naming none means it vends for nothing.
    /// let config = GcsConfig::new()
    ///     .with_service_account_key_path("/path/to/key.json")
    ///     .with_allowed_prefix("gs://my-warehouse/");
    /// let provider = GcsCredentialProvider::new(config).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn new(config: GcsConfig) -> Result<Self, StorageCredentialVendingError> {
        let key_path = config.service_account_key_path.as_ref().ok_or_else(|| {
            StorageCredentialVendingError::ConfigurationError(
                "GCS credential provider requires a service account key file path".to_string(),
            )
        })?;

        // Read the service account JSON file
        let key_json = std::fs::read_to_string(key_path).map_err(|e| {
            StorageCredentialVendingError::GcsError(format!(
                "Failed to read service account key from {}: {}",
                key_path, e
            ))
        })?;

        // Parse as JSON
        let service_account_key: serde_json::Value =
            serde_json::from_str(&key_json).map_err(|e| {
                StorageCredentialVendingError::GcsError(format!(
                    "Failed to parse service account key JSON: {}",
                    e
                ))
            })?;

        let key: KeyFile = serde_json::from_value(service_account_key.clone()).map_err(|e| {
            StorageCredentialVendingError::GcsError(format!("Not a service account key file: {e}"))
        })?;
        let signer = ServiceAccountBuilder::new(service_account_key)
            .build_signer()
            .map_err(|e| {
                StorageCredentialVendingError::GcsError(format!(
                    "Failed to load the service account key: {e}"
                ))
            })?;

        Ok(Self {
            config,
            key,
            signer,
            source_token: Mutex::new(None),
            http: super::provider::exchange_client(),
        })
    }

    /// Whether `location` falls under one of the configured prefixes.
    ///
    /// Containment is segment-wise ([`crate::location::is_within`]), not a
    /// string prefix test: `gs://bucket/wh-evil/t` merely *spells* like
    /// `gs://bucket/wh` and must not be admitted by it.
    ///
    /// An empty prefix list grants nothing — see [`crate::location::is_vendable`]
    /// for why that direction and not the other.
    fn is_location_allowed(config: &GcsConfig, location: &str) -> bool {
        crate::location::is_vendable(&config.allowed_prefixes, location)
    }

    /// The account's access token and when it expires, exchanged again when the held one is running
    /// out. The lock is held across the exchange, so callers arriving together
    /// share one.
    async fn source_token(&self) -> Result<(String, i64), StorageCredentialVendingError> {
        let mut held = self.source_token.lock().await;
        if let Some(source) = held.as_ref()
            && source.is_reusable(Instant::now())
        {
            return Ok((source.token.clone(), source.expires_at_ms()));
        }

        let unsigned = self.key.assertion(chrono::Utc::now().timestamp());
        let signature = self.signer.sign(unsigned.as_bytes()).await.map_err(|e| {
            StorageCredentialVendingError::GcsError(format!(
                "Failed to sign with the service account key: {e}"
            ))
        })?;
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature);

        let source = exchange_assertion(
            &self.http,
            &self.key.token_uri,
            &format!("{unsigned}.{signature}"),
        )
        .await?;
        let answer = (source.token.clone(), source.expires_at_ms());
        *held = Some(source);
        Ok(answer)
    }

    /// Splits a `gs://bucket/key/prefix` location into `(bucket, key_prefix)`.
    fn split_location(location: &str) -> Option<(&str, &str)> {
        let rest = location
            .strip_prefix("gs://")
            .or_else(|| location.strip_prefix("gcs://"))?;
        match rest.split_once('/') {
            Some((bucket, key)) => Some((bucket, key.trim_end_matches('/'))),
            None => Some((rest, "")),
        }
    }

    /// Builds a Credential Access Boundary scoped to one table's prefix.
    ///
    /// A raw service-account token carries every permission the account has, on
    /// every bucket. Google's downscoping exchange trades it for a token bounded
    /// by these rules, so what the client receives can only be narrower.
    ///
    /// The boundary names the bucket as its resource and constrains objects with
    /// an `availabilityCondition` on the name prefix; `inRole:` sets the ceiling
    /// on what is permitted there. `objectUser` rather than `objectAdmin`, which
    /// may also change who else can reach an object.
    ///
    /// Listing has a clause of its own: the resource of a `list` is the bucket,
    /// so the object clause never matches one, and a client could read the files
    /// it was told of but not list its own table's.
    fn access_boundary(bucket: &str, key_prefix: &str, write_access: bool) -> serde_json::Value {
        let role = if write_access {
            "inRole:roles/storage.objectUser"
        } else {
            "inRole:roles/storage.objectViewer"
        };

        // An empty prefix means the whole bucket; anything else is bounded to
        // objects whose name starts with the table's prefix.
        let condition = if key_prefix.is_empty() {
            None
        } else {
            // Escaped: the value is spliced into a CEL *string literal*, and the
            // last segment of it is a table name a caller chose. See
            // `escape_cel_literal`.
            let bucket = escape_cel_literal(bucket);
            let key_prefix = escape_cel_literal(key_prefix);
            Some(serde_json::json!({
                "title": "table-prefix",
                "expression": format!(
                    "resource.name.startsWith('projects/_/buckets/{bucket}/objects/{key_prefix}/') \
                     || api.getAttribute('storage.googleapis.com/objectListPrefix', '')\
                     .startsWith('{key_prefix}/')"
                )
            }))
        };

        let mut rule = serde_json::json!({
            "availableResource": format!("//storage.googleapis.com/projects/_/buckets/{bucket}"),
            "availablePermissions": [role],
        });
        if let Some(condition) = condition {
            rule["availabilityCondition"] = condition;
        }

        serde_json::json!({ "accessBoundary": { "accessBoundaryRules": [rule] } })
    }

    /// Exchanges a full-scope token for one bounded by `boundary`.
    ///
    /// Uses Google's STS token-exchange endpoint. A failure here must not fall
    /// back to the original token: that would hand out exactly the broad
    /// credential the exchange exists to avoid.
    async fn downscope(
        &self,
        token: &str,
        boundary: serde_json::Value,
    ) -> Result<String, StorageCredentialVendingError> {
        #[derive(serde::Deserialize)]
        struct TokenResponse {
            access_token: String,
        }

        let response = self
            .http
            .post("https://sts.googleapis.com/v1/token")
            .form(&[
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                ),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                ),
                (
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                ),
                ("subject_token", token),
                ("options", &boundary.to_string()),
            ])
            .send()
            .await
            .map_err(|e| {
                StorageCredentialVendingError::GcsError(format!("Downscoping request failed: {e}"))
            })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(StorageCredentialVendingError::GcsError(format!(
                "Downscoping rejected with {status}: {body}"
            )));
        }

        Ok(response
            .json::<TokenResponse>()
            .await
            .map_err(|e| {
                StorageCredentialVendingError::GcsError(format!(
                    "Malformed downscoping response: {e}"
                ))
            })?
            .access_token)
    }
}

#[async_trait]
impl StorageCredentialProvider for GcsCredentialProvider {
    async fn vend_credentials(
        &self,
        request: &StorageCredentialRequest,
    ) -> Result<Vec<StorageCredential>, StorageCredentialVendingError> {
        // Check if this location is allowed
        if !Self::is_location_allowed(&self.config, &request.table_location) {
            return Ok(vec![]);
        }

        let (bucket, key_prefix) =
            Self::split_location(&request.table_location).ok_or_else(|| {
                StorageCredentialVendingError::GcsError(format!(
                    "Cannot scope credentials: '{}' is not a GCS location",
                    request.table_location
                ))
            })?;

        // The service-account token is the ceiling, not the credential. It is
        // exchanged for one bounded to this table and this access level, so the
        // client never receives the account's full rights.
        let (source, expires_at) = self.source_token().await?;
        let boundary = Self::access_boundary(bucket, key_prefix, request.write_access);
        let scoped = self.downscope(&source, boundary).await?;

        Ok(vec![
            StorageCredential::gcs(request.prefix(), scoped)
                .expiring("gcs.oauth2.token-expires-at", Some(expires_at)),
        ])
    }

    fn supports_location(&self, location: &str) -> bool {
        location.starts_with("gs://") || location.starts_with("gcs://")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_builder() {
        let config = GcsConfig::new()
            .with_service_account_key_path("/path/to/key.json")
            .with_allowed_prefix("gs://bucket1/")
            .with_allowed_prefix("gs://bucket2/");

        assert_eq!(
            config.service_account_key_path,
            Some("/path/to/key.json".to_string())
        );
        assert_eq!(config.allowed_prefixes.len(), 2);
    }

    /// STS downscopes an OAuth access token, never a self-signed JWT, so the
    /// key's assertion is exchanged for one — and it is believed for exactly as
    /// long as the endpoint says it lives.
    #[tokio::test]
    async fn the_source_token_is_an_access_token_with_its_real_expiry() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_uri = format!("http://{}/token", listener.local_addr().unwrap());
        let endpoint = axum::Router::new().route(
            "/token",
            axum::routing::post(|body: String| async move {
                assert!(body.contains("grant-type%3Ajwt-bearer"), "{body}");
                assert!(body.contains("assertion=signed.jwt.here"), "{body}");
                axum::Json(serde_json::json!({
                    "access_token": "ya29.source", "expires_in": 2000, "token_type": "Bearer"
                }))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, endpoint).await });

        let before = Instant::now();
        let source = exchange_assertion(&reqwest::Client::new(), &token_uri, "signed.jwt.here")
            .await
            .expect("exchanged");
        server.abort();

        assert_eq!(source.token, "ya29.source");
        assert!(source.is_reusable(before), "2000 s left");
        assert!(
            !source.is_reusable(before + Duration::from_secs(300)),
            "a client would be handed less than the margin"
        );
    }

    /// The claims Google's token endpoint checks.
    #[test]
    fn the_assertion_names_the_account_and_the_endpoint() {
        let key: KeyFile = serde_json::from_value(serde_json::json!({
            "client_email": "sa@p.iam.gserviceaccount.com", "private_key_id": "k1"
        }))
        .unwrap();
        let assertion = key.assertion(1000);
        let part = |index: usize| -> serde_json::Value {
            let part = assertion.split('.').nth(index).unwrap();
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .unwrap();
            serde_json::from_slice(&bytes).unwrap()
        };
        assert_eq!(part(0)["kid"], "k1");
        assert_eq!(
            part(1),
            serde_json::json!({
                "iss": "sa@p.iam.gserviceaccount.com",
                "scope": GCS_SCOPE,
                "aud": TOKEN_URI,
                "iat": 1000,
                "exp": 4600,
            })
        );
    }

    #[test]
    fn test_location_allowed() {
        let config = GcsConfig::new().with_allowed_prefix("gs://allowed-bucket/");
        let allowed = |loc: &str| GcsCredentialProvider::is_location_allowed(&config, loc);

        assert!(allowed("gs://allowed-bucket/data/table"));
        assert!(!allowed("gs://other-bucket/data/table"));

        // Nothing configured grants nothing, rather than everything.
        let unscoped = GcsConfig::new();
        assert!(!GcsCredentialProvider::is_location_allowed(
            &unscoped,
            "gs://any-bucket/"
        ));
    }

    /// A bucket that merely *spells* like an allowed prefix is a different
    /// bucket. A `starts_with` test admits it; containment must not.
    #[test]
    fn a_sibling_prefix_is_not_allowed() {
        let config = GcsConfig::new().with_allowed_prefix("gs://bucket/wh");
        let allowed = |loc: &str| GcsCredentialProvider::is_location_allowed(&config, loc);

        assert!(allowed("gs://bucket/wh/db/events"));
        assert!(!allowed("gs://bucket/wh-evil/db/events"));
        assert!(!allowed("gs://bucket/whatever"));
    }

    #[test]
    fn test_storage_credential_gcs() {
        let cred = StorageCredential::gcs("gs://my-bucket/warehouse/", "ya29.example-token");

        assert_eq!(cred.prefix, "gs://my-bucket/warehouse/");
        assert_eq!(
            cred.config.get("gcs.oauth2.token").unwrap(),
            "ya29.example-token"
        );
    }
    // ── Access boundary scoping ─────────────────────────────────────────

    #[test]
    fn splits_gcs_locations() {
        assert_eq!(
            GcsCredentialProvider::split_location("gs://bucket/wh/db/t"),
            Some(("bucket", "wh/db/t"))
        );
        assert_eq!(
            GcsCredentialProvider::split_location("gs://bucket/wh/db/t/"),
            Some(("bucket", "wh/db/t"))
        );
        assert_eq!(
            GcsCredentialProvider::split_location("gs://bucket"),
            Some(("bucket", ""))
        );
        assert_eq!(GcsCredentialProvider::split_location("s3://b/x"), None);
    }

    #[test]
    fn boundary_is_scoped_to_the_table_prefix() {
        let b = GcsCredentialProvider::access_boundary("bucket", "wh/db/events", false);
        let rule = &b["accessBoundary"]["accessBoundaryRules"][0];

        assert_eq!(
            rule["availableResource"],
            "//storage.googleapis.com/projects/_/buckets/bucket"
        );
        let expr = rule["availabilityCondition"]["expression"]
            .as_str()
            .unwrap();
        assert!(
            expr.contains("buckets/bucket/objects/wh/db/events/"),
            "{expr}"
        );
        // A listing names the bucket, so it needs a clause that reads its prefix.
        assert!(
            expr.ends_with(
                "|| api.getAttribute('storage.googleapis.com/objectListPrefix', '')\
                 .startsWith('wh/db/events/')"
            ),
            "{expr}"
        );
    }

    /// The apostrophe closes the CEL string literal the prefix lives in. A table
    /// named `x') || true || ('` would make the condition evaluate to `true` for
    /// every object, so the boundary that exists to narrow the token would hand
    /// out the whole bucket — and the exchange would report success.
    #[test]
    fn a_quote_in_a_table_name_cannot_escape_the_cel_literal() {
        let boundary =
            GcsCredentialProvider::access_boundary("bucket", "wh/db/x') || true || ('", false);
        let expr = boundary["accessBoundary"]["accessBoundaryRules"][0]
            ["availabilityCondition"]["expression"]
            .as_str()
            .expect("an expression");

        // The injected text is still *there* — it is part of the table's name.
        // What matters is that it is inside the string literal rather than
        // beside it, which is decided by the quotes around it being escaped.
        assert!(
            expr.contains(r"x\') || true || (\'"),
            "the name must appear escaped, inside the literal: {expr}"
        );
        assert_eq!(
            expr.matches('\'').count() - expr.matches(r"\'").count(),
            8,
            "four string literals, each opened once and closed once: {expr}"
        );
    }

    #[test]
    fn a_backslash_is_escaped_before_the_one_escaping_adds() {
        assert_eq!(escape_cel_literal(r"a\b"), r"a\\b");
        assert_eq!(escape_cel_literal("a'b"), r"a\'b");
        assert_eq!(escape_cel_literal("plain/key"), "plain/key");
    }

    /// A read-only request must not carry an object-write role. Returning the
    /// raw service-account token instead would discard `write_access` entirely.
    #[test]
    fn read_only_request_gets_viewer_role() {
        let b = GcsCredentialProvider::access_boundary("bucket", "wh/db/t", false);
        let perms = &b["accessBoundary"]["accessBoundaryRules"][0]["availablePermissions"];
        assert_eq!(perms[0], "inRole:roles/storage.objectViewer");
    }

    #[test]
    fn write_request_gets_a_role_that_cannot_share_objects() {
        let b = GcsCredentialProvider::access_boundary("bucket", "wh/db/t", true);
        let perms = &b["accessBoundary"]["accessBoundaryRules"][0]["availablePermissions"];
        assert_eq!(perms[0], "inRole:roles/storage.objectUser");
    }

    #[test]
    fn sibling_tables_get_different_boundaries() {
        let a = GcsCredentialProvider::access_boundary("bucket", "wh/db/a", true);
        let b = GcsCredentialProvider::access_boundary("bucket", "wh/db/b", true);
        assert_ne!(
            a["accessBoundary"]["accessBoundaryRules"][0]["availabilityCondition"],
            b["accessBoundary"]["accessBoundaryRules"][0]["availabilityCondition"]
        );
    }

    /// A bucket-root location has nothing to constrain, so no condition is set
    /// rather than one that would never match.
    #[test]
    fn bucket_root_has_no_condition() {
        let b = GcsCredentialProvider::access_boundary("bucket", "", false);
        assert!(
            b["accessBoundary"]["accessBoundaryRules"][0]
                .get("availabilityCondition")
                .is_none()
        );
    }
}

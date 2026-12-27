//! AWS STS credential provider for S3 storage access.
//!
//! This provider uses AWS STS AssumeRole to vend temporary credentials
//! for accessing table data in S3.

use async_trait::async_trait;
use aws_config::BehaviorVersion;
use aws_sdk_sts::Client as StsClient;

use super::provider::{
    StorageCredential, StorageCredentialProvider, StorageCredentialRequest,
    StorageCredentialVendingError,
};

/// Default credential duration (1 hour).
const DEFAULT_DURATION_SECONDS: i32 = 3600;

/// The session lifetimes `AssumeRole` accepts.
const DURATION_SECONDS: std::ops::RangeInclusive<i64> = 900..=43_200;

/// AWS STS credential provider configuration.
#[derive(Debug, Clone)]
pub struct AwsStsConfig {
    /// AWS region for STS calls.
    pub region: String,

    /// IAM role ARN to assume for vending credentials.
    /// The role should have permissions to access the S3 bucket(s).
    pub role_arn: String,

    /// External ID for the assume role call (optional, for cross-account access).
    pub external_id: Option<String>,

    /// Duration of the vended credentials in seconds: 900 to 43200 (default:
    /// 3600). Past an hour the role's own maximum session duration must allow it.
    pub duration_seconds: i32,

    /// S3 bucket prefixes that this provider can grant access to.
    /// If empty, it vends for nothing.
    pub allowed_prefixes: Vec<String>,
}

impl AwsStsConfig {
    /// Creates a new AWS STS config with the specified role ARN.
    pub fn new(region: impl Into<String>, role_arn: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            role_arn: role_arn.into(),
            external_id: None,
            duration_seconds: DEFAULT_DURATION_SECONDS,
            allowed_prefixes: vec![],
        }
    }

    /// The AWS partition the role is in: `aws`, `aws-cn` or `aws-us-gov`.
    ///
    /// A session policy naming buckets in another partition matches nothing, so
    /// the credential would be vended and every request made with it refused.
    fn partition(&self) -> &str {
        self.role_arn.split(':').nth(1).unwrap_or("aws")
    }

    /// Sets the external ID for cross-account access.
    pub fn with_external_id(mut self, external_id: impl Into<String>) -> Self {
        self.external_id = Some(external_id.into());
        self
    }

    /// Sets the credential duration in seconds.
    pub fn with_duration_seconds(mut self, seconds: i32) -> Self {
        self.duration_seconds = seconds;
        self
    }

    /// Adds an allowed S3 prefix.
    pub fn with_allowed_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.allowed_prefixes.push(prefix.into());
        self
    }

    /// Sets the allowed S3 prefixes.
    pub fn with_allowed_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.allowed_prefixes = prefixes;
        self
    }
}

/// AWS STS credential provider.
///
/// Uses STS AssumeRole to vend temporary credentials for S3 access.
/// The vended credentials inherit permissions from the assumed role.
#[derive(Debug)]
pub struct AwsStsCredentialProvider {
    config: AwsStsConfig,
    sts_client: StsClient,
}

impl AwsStsCredentialProvider {
    /// Creates a new AWS STS credential provider.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use rustberg::credentials::AwsStsCredentialProvider;
    /// use rustberg::credentials::aws::AwsStsConfig;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // The prefixes are the provider's whole scope: it signs for these and
    /// // nothing else, and naming none means it signs for nothing.
    /// let config = AwsStsConfig::new("us-east-1", "arn:aws:iam::123456789012:role/IcebergAccess")
    ///     .with_allowed_prefix("s3://my-warehouse/");
    /// let provider = AwsStsCredentialProvider::new(config).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn new(config: AwsStsConfig) -> Result<Self, StorageCredentialVendingError> {
        super::provider::require_lifetime(config.duration_seconds.into(), &DURATION_SECONDS)?;

        let aws_config = aws_config::defaults(BehaviorVersion::latest())
            .region(aws_config::Region::new(config.region.clone()))
            .load()
            .await;

        let sts_client = StsClient::new(&aws_config);

        Ok(Self { config, sts_client })
    }

    /// Whether `location` falls under one of the configured prefixes.
    ///
    /// Containment is segment-wise ([`crate::location::is_vendable`]), not a
    /// string prefix test: `s3://bucket/wh-evil/t` merely *spells* like
    /// `s3://bucket/wh` and must not be admitted by it. An empty prefix list
    /// grants nothing — see there for why that direction and not the other.
    fn is_location_allowed(config: &AwsStsConfig, location: &str) -> bool {
        crate::location::is_vendable(&config.allowed_prefixes, location)
    }

    /// Splits an `s3://bucket/key/prefix` location into `(bucket, key_prefix)`.
    fn split_location(location: &str) -> Option<(&str, &str)> {
        let (bucket, key) = crate::location::split_s3(location)?;
        Some((bucket, key.trim_end_matches('/')))
    }

    /// Builds an inline STS session policy scoped to one table's prefix.
    ///
    /// Without this, `AssumeRole` returns the role's *full* permissions: a
    /// caller asking to read one table receives credentials for everything the
    /// role can reach, and a read-only request is indistinguishable from a write
    /// one. The session policy is the mechanism that makes vending
    /// downgrade-only — the effective permission is the intersection of the role
    /// and this document.
    ///
    /// # Errors
    ///
    /// Returns an error if the location is not an S3 URL, or if the resulting
    /// policy exceeds the STS limit. AWS caps an inline session policy at 2048
    /// characters of plaintext; a single-prefix policy is far below that, but a
    /// pathological location could not be scoped safely and must fail rather
    /// than fall back to an unscoped credential.
    fn session_policy(
        partition: &str,
        location: &str,
        write_access: bool,
    ) -> Result<String, StorageCredentialVendingError> {
        const MAX_SESSION_POLICY: usize = 2048;

        let (bucket, key_prefix) = Self::split_location(location).ok_or_else(|| {
            StorageCredentialVendingError::AwsStsError(format!(
                "Cannot scope credentials: '{location}' is not an S3 location"
            ))
        })?;

        // Escaped, because everything after this point is IAM's pattern language
        // and the bucket and key come from a table location a caller influences.
        let bucket = escape_iam(bucket);
        let key_prefix = escape_iam(key_prefix);

        let object_arn = if key_prefix.is_empty() {
            format!("arn:{partition}:s3:::{bucket}/*")
        } else {
            format!("arn:{partition}:s3:::{bucket}/{key_prefix}/*")
        };
        let list_prefix = if key_prefix.is_empty() {
            "*".to_string()
        } else {
            format!("{key_prefix}/*")
        };

        let mut object_actions = vec!["s3:GetObject", "s3:GetObjectVersion"];
        if write_access {
            object_actions.extend_from_slice(&[
                "s3:PutObject",
                "s3:DeleteObject",
                "s3:AbortMultipartUpload",
            ]);
        }

        let policy = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "TableObjects",
                    "Effect": "Allow",
                    "Action": object_actions,
                    "Resource": object_arn
                },
                {
                    // Listing is bucket-scoped in S3, so it is constrained by an
                    // explicit prefix condition instead of by the resource ARN.
                    "Sid": "ListTablePrefix",
                    "Effect": "Allow",
                    "Action": "s3:ListBucket",
                    "Resource": format!("arn:{partition}:s3:::{bucket}"),
                    "Condition": { "StringLike": { "s3:prefix": [list_prefix] } }
                }
            ]
        })
        .to_string();

        if policy.len() > MAX_SESSION_POLICY {
            return Err(StorageCredentialVendingError::AwsStsError(format!(
                "Scoped session policy for '{location}' is {} characters, over the STS limit of \
                 {MAX_SESSION_POLICY}; refusing to vend an unscoped credential",
                policy.len()
            )));
        }

        Ok(policy)
    }
}

/// Escapes the characters IAM reads as pattern syntax.
///
/// # Why a table name reaches this at all
///
/// The `Resource` ARN and the `s3:prefix` condition below are built from the
/// table's storage location, and the last segment of that location is the
/// table's *name*. A name may contain any Unicode outside general category `C`
/// (`names`), which includes `*` and `?` — and both are
/// wildcards to IAM.
///
/// Interpolating them raw widens the credential instead of narrowing it. A table
/// named `*` in namespace `db` yields `arn:aws:s3:::bucket/wh/db/*/*`, which
/// matches every object under every *sibling* table — so a caller permitted to
/// create one table, and to read it, receives read access to all of them. A
/// policy that grants `Read` on one specific table is escaped that way too.
/// `$` is escaped with them because `${…}` introduces a policy variable.
///
/// IAM defines `${*}`, `${?}` and `${$}` as the literal forms, so the escaped
/// prefix still names exactly the object it was built from. `$` goes first, or
/// the `$` in a replacement would be escaped again.
///
/// The alternative — forbidding these characters in a name — would reject names
/// Iceberg permits, to fix a problem that belongs to one of four places a name
/// is used. Escaping at the boundary is the same choice
/// [`catalog::v1::sign`](crate::catalog::v1::sign) makes when a key becomes a
/// URL path.
fn escape_iam(value: &str) -> String {
    value
        .replace('$', "${$}")
        .replace('*', "${*}")
        .replace('?', "${?}")
}

#[async_trait]
impl StorageCredentialProvider for AwsStsCredentialProvider {
    async fn vend_credentials(
        &self,
        request: &StorageCredentialRequest,
    ) -> Result<Vec<StorageCredential>, StorageCredentialVendingError> {
        // Check if this location is allowed
        if !Self::is_location_allowed(&self.config, &request.table_location) {
            return Ok(vec![]);
        }

        // Build the assume role request
        let session_name = request.session_name();

        // Scope the credential to this table and this access level. The
        // effective permission is the intersection of the role and this policy,
        // so the result can only ever be narrower than what Rustberg holds.
        let policy = Self::session_policy(
            self.config.partition(),
            &request.table_location,
            request.write_access,
        )?;

        let mut assume_role = self
            .sts_client
            .assume_role()
            .role_arn(&self.config.role_arn)
            .role_session_name(&session_name)
            .duration_seconds(self.config.duration_seconds)
            .policy(policy);

        if let Some(ref external_id) = self.config.external_id {
            assume_role = assume_role.external_id(external_id);
        }

        // Execute the assume role call
        let response = assume_role.send().await.map_err(|e| {
            StorageCredentialVendingError::AwsStsError(format!(
                "Failed to assume role {}: {}",
                self.config.role_arn, e
            ))
        })?;

        // Extract the credentials
        let credentials = response.credentials.ok_or_else(|| {
            StorageCredentialVendingError::AwsStsError(
                "AssumeRole response did not contain credentials".to_string(),
            )
        })?;

        let access_key_id = credentials.access_key_id;
        let secret_access_key = credentials.secret_access_key;
        let session_token = credentials.session_token;
        let expires_at = credentials.expiration.to_millis().ok();

        // Build the storage credential
        let credential = StorageCredential::s3(
            request.prefix(),
            access_key_id,
            secret_access_key,
            Some(session_token),
        )
        .expiring("s3.session-token-expires-at-ms", expires_at);

        Ok(vec![credential])
    }

    fn supports_location(&self, location: &str) -> bool {
        Self::split_location(location).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_builder() {
        let config = AwsStsConfig::new("us-west-2", "arn:aws:iam::123456789012:role/TestRole")
            .with_external_id("ext-123")
            .with_duration_seconds(1800)
            .with_allowed_prefix("s3://bucket1/")
            .with_allowed_prefix("s3://bucket2/");

        assert_eq!(config.region, "us-west-2");
        assert_eq!(config.role_arn, "arn:aws:iam::123456789012:role/TestRole");
        assert_eq!(config.external_id, Some("ext-123".to_string()));
        assert_eq!(config.duration_seconds, 1800);
        assert_eq!(config.allowed_prefixes.len(), 2);
    }

    /// A bucket prefix that merely *spells* like an allowed one is a different
    /// prefix. A `starts_with` test admits it; containment must not.
    #[test]
    fn a_sibling_prefix_is_not_allowed() {
        let config = AwsStsConfig::new("us-east-1", "arn:aws:iam::123:role/Test")
            .with_allowed_prefix("s3://bucket/wh");
        let allowed = |loc: &str| AwsStsCredentialProvider::is_location_allowed(&config, loc);

        assert!(allowed("s3://bucket/wh/db/events"));
        assert!(!allowed("s3://bucket/wh-evil/db/events"));
        assert!(!allowed("s3://other-bucket/wh/db/events"));
    }

    /// Hadoop-style URLs name the same bucket, so a warehouse written `s3://`
    /// must still admit a table addressed `s3a://`.
    #[test]
    fn hadoop_scheme_aliases_are_allowed() {
        let config = AwsStsConfig::new("us-east-1", "arn:aws:iam::123:role/Test")
            .with_allowed_prefix("s3://bucket/wh");
        assert!(AwsStsCredentialProvider::is_location_allowed(
            &config,
            "s3a://bucket/wh/db/t"
        ));
    }

    /// A provider told about no prefixes vends for nothing.
    ///
    /// The dangerous reading is the other one: a config built without naming a
    /// scope would sign for any bucket the assumed role can reach, which is the
    /// server's whole storage authority handed to whoever asked first.
    #[test]
    fn an_unscoped_config_allows_no_location() {
        let config = AwsStsConfig::new("us-east-1", "arn:aws:iam::123:role/Test");
        assert!(config.allowed_prefixes.is_empty());
        assert!(!AwsStsCredentialProvider::is_location_allowed(
            &config,
            "s3://any-bucket/anything"
        ));
    }
    // ── Session policy scoping ──────────────────────────────────────────

    fn policy(location: &str, write: bool) -> serde_json::Value {
        let raw =
            AwsStsCredentialProvider::session_policy("aws", location, write).expect("scopable");
        serde_json::from_str(&raw).expect("valid JSON")
    }

    #[test]
    fn splits_s3_locations() {
        assert_eq!(
            AwsStsCredentialProvider::split_location("s3://bucket/wh/db/t"),
            Some(("bucket", "wh/db/t"))
        );
        assert_eq!(
            AwsStsCredentialProvider::split_location("s3://bucket/wh/db/t/"),
            Some(("bucket", "wh/db/t"))
        );
        assert_eq!(
            AwsStsCredentialProvider::split_location("s3://bucket"),
            Some(("bucket", ""))
        );
        assert_eq!(AwsStsCredentialProvider::split_location("gs://b/x"), None);
    }

    /// A table name may contain any Unicode outside general category `C`, and
    /// `*` is a wildcard to IAM. Interpolated raw, a table named `*` yields
    /// `arn:aws:s3:::bucket/wh/db/*/*` — read access to every sibling table,
    /// from the ability to create one.
    #[test]
    fn a_wildcard_in_a_table_name_cannot_widen_the_policy() {
        let p = policy("s3://bucket/wh/db/*", false);

        assert_eq!(
            p["Statement"][0]["Resource"], "arn:aws:s3:::bucket/wh/db/${*}/*",
            "the name's asterisk must be IAM's literal form, not a wildcard"
        );
        assert_eq!(
            p["Statement"][1]["Condition"]["StringLike"]["s3:prefix"][0],
            "wh/db/${*}/*"
        );
    }

    #[test]
    fn every_iam_metacharacter_in_a_name_is_escaped() {
        let p = policy("s3://bucket/wh/db/a*b?c$d", false);
        assert_eq!(
            p["Statement"][0]["Resource"],
            "arn:aws:s3:::bucket/wh/db/a${*}b${?}c${$}d/*"
        );
    }

    /// `$` must be escaped before `*` and `?`, or the `$` this introduces would
    /// be escaped a second time and the prefix would name a different object.
    #[test]
    fn escaping_does_not_double_escape_its_own_output() {
        assert_eq!(escape_iam("a*b"), "a${*}b");
        assert_eq!(escape_iam("$"), "${$}");
        assert_eq!(escape_iam("plain/key"), "plain/key");
    }

    /// The credential must reach the requested table's prefix and nothing above it.
    #[test]
    fn policy_is_scoped_to_the_table_prefix() {
        let p = policy("s3://bucket/wh/db/events", false);
        let objects = &p["Statement"][0];

        assert_eq!(objects["Resource"], "arn:aws:s3:::bucket/wh/db/events/*");
        assert_eq!(
            p["Statement"][1]["Condition"]["StringLike"]["s3:prefix"][0],
            "wh/db/events/*"
        );
    }

    /// A read-only request must not yield write permissions.
    #[test]
    fn read_only_request_grants_no_writes() {
        let actions = policy("s3://bucket/wh/db/t", false)["Statement"][0]["Action"].clone();
        let actions: Vec<String> = serde_json::from_value(actions).unwrap();

        assert!(actions.contains(&"s3:GetObject".to_string()));
        for forbidden in ["s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"] {
            assert!(
                !actions.contains(&forbidden.to_string()),
                "read-only credential granted {forbidden}"
            );
        }
    }

    #[test]
    fn write_request_grants_writes() {
        let actions = policy("s3://bucket/wh/db/t", true)["Statement"][0]["Action"].clone();
        let actions: Vec<String> = serde_json::from_value(actions).unwrap();

        for expected in ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"] {
            assert!(
                actions.contains(&expected.to_string()),
                "missing {expected}"
            );
        }
    }

    /// Two tables in the same bucket must not be reachable from one another's
    /// credential.
    #[test]
    fn sibling_tables_are_not_reachable() {
        let a = policy("s3://bucket/wh/db/a", true);
        let b = policy("s3://bucket/wh/db/b", true);
        assert_ne!(a["Statement"][0]["Resource"], b["Statement"][0]["Resource"]);
        assert_eq!(
            a["Statement"][0]["Resource"],
            "arn:aws:s3:::bucket/wh/db/a/*"
        );
    }

    /// A non-S3 location cannot be scoped, so it must fail rather than fall back
    /// to an unscoped credential.
    #[test]
    fn unscopable_location_is_refused() {
        assert!(AwsStsCredentialProvider::session_policy("aws", "gs://bucket/x", false).is_err());
    }

    /// Buckets in China and GovCloud have ARNs of their own partition; a policy
    /// naming `arn:aws:` there grants nothing.
    #[test]
    fn the_policy_names_buckets_in_the_roles_partition() {
        for (role, resource) in [
            ("arn:aws:iam::123:role/T", "arn:aws:s3:::b/t/*"),
            ("arn:aws-cn:iam::123:role/T", "arn:aws-cn:s3:::b/t/*"),
            (
                "arn:aws-us-gov:iam::123:role/T",
                "arn:aws-us-gov:s3:::b/t/*",
            ),
        ] {
            let config = AwsStsConfig::new("r", role);
            let raw =
                AwsStsCredentialProvider::session_policy(config.partition(), "s3://b/t", true)
                    .expect("scopable");
            assert!(raw.contains(&format!("\"{resource}\"")), "{raw}");
        }
    }

    /// STS caps an inline session policy at 2048 characters.
    #[test]
    fn policy_fits_the_sts_limit() {
        let deep = format!("s3://bucket/{}", vec!["level"; 20].join("/"));
        let raw = AwsStsCredentialProvider::session_policy("aws", &deep, true).expect("scopable");
        assert!(raw.len() <= 2048, "policy was {} characters", raw.len());
    }

    /// STS accepts 900 to 43 200 seconds. Outside that every vend would fail at
    /// request time with an error only the server's log explains.
    #[tokio::test]
    async fn a_lifetime_sts_would_reject_is_refused_at_startup() {
        for (seconds, accepted) in [
            (0, false),
            (899, false),
            (43_201, false),
            (900, true),
            (43_200, true),
        ] {
            let config = AwsStsConfig::new("us-east-1", "arn:aws:iam::123:role/Test")
                .with_duration_seconds(seconds);
            assert_eq!(
                AwsStsCredentialProvider::new(config).await.is_ok(),
                accepted,
                "{seconds}"
            );
        }
    }
}

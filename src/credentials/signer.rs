//! Remote request signing: the delegation form where the engine holds no
//! credential at all.
//!
//! A vended credential is a *standing* grant: for its lifetime the holder reads
//! and writes every object under a table's prefix without Rustberg seeing any of
//! it, and revoking a policy does not revoke it. Signing inverts that — every
//! request is authorized against the policy set at that moment, so a revocation
//! takes effect on the next object read. The cost is a round trip per object,
//! which is why both forms exist and the client picks with
//! `X-Iceberg-Access-Delegation`.
//!
//! This module is the **signing primitive only**: given a request that has
//! already been authorized, produce the headers that make it valid to the
//! storage service. It knows nothing about tables, policy or locations —
//! [`catalog::v1::sign`] owns all of that. A signer that also decided what was
//! permitted would be a second authorization implementation.
//!
//! [`catalog::v1::sign`]: crate::catalog::v1::sign

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;

/// Multi-valued header map, in the shape the REST spec's `MultiValuedMap` takes.
pub type HeaderMultiMap = BTreeMap<String, Vec<String>>;

/// Why a request could not be signed.
#[derive(Debug, Error)]
pub enum SigningError {
    /// No signer is configured for this storage service.
    #[error("Remote signing is not configured for this storage location")]
    NotConfigured,

    /// The request cannot be expressed as something signable.
    #[error("Request cannot be signed: {0}")]
    Unsignable(String),

    /// The server's own credentials could not be resolved or used.
    #[error("Signing failed: {0}")]
    Failed(String),
}

/// One storage request a client wants signed.
///
/// Borrowed rather than owned: the caller has already parsed and validated all
/// of it, and copying a request body that may be kilobytes of delete keys to
/// hand it one layer down is waste.
#[derive(Debug, Clone, Copy)]
pub struct SignRequest<'a> {
    /// HTTP method, uppercase.
    pub method: &'a str,
    /// The full request URI, in the spelling the caller checked.
    ///
    /// Signed and handed back byte for byte. A signer that normalised it again
    /// would sign another request than the one that was authorized.
    pub uri: &'a str,
    /// Region the client will send the request to.
    pub region: &'a str,
    /// Headers the client will send. Those the storage service acts on are
    /// signed; `Host` is always the one in `uri`.
    pub headers: &'a HeaderMultiMap,
    /// Request body, when the client supplied one.
    ///
    /// Only `DeleteObjects` sends one, because its keys are in the body rather
    /// than the path and the signature has to cover them.
    pub body: Option<&'a str>,
}

/// The headers to add to the client's request, and the URI to send it to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    /// URI the client should use.
    pub uri: String,
    /// **Only the headers signing added.**
    ///
    /// Not the client's own headers echoed back. The two reference clients
    /// merge this map differently — the Java client lets the original request
    /// win on any key collision, while PyIceberg *appends* every returned
    /// header to the request it already built — so returning the client's own
    /// headers is either a no-op or a duplicate of every one of them. Returning
    /// exactly the new ones is correct under both.
    pub headers: HeaderMultiMap,
}

/// Signs storage requests on a caller's behalf.
#[async_trait]
pub trait RequestSigner: Send + Sync + Debug {
    /// Signs `request`.
    ///
    /// # Errors
    ///
    /// [`SigningError`] when no signer serves this location, the request is not
    /// signable, or the server's own credentials could not be used.
    async fn sign(&self, request: SignRequest<'_>) -> Result<SignedRequest, SigningError>;

    /// Pre-signs a **read** of one object, as a URL the client fetches directly.
    ///
    /// # Why this is a separate operation and not `sign` with a flag
    ///
    /// The two differ in when the signature is used and for how long, which is
    /// the whole security difference between them. A signature from [`sign`] is
    /// minted for a request the client is about to make and is used once; a
    /// pre-signed URL carries its authorisation *in the URL* and is replayable by
    /// anyone holding it until it expires. Giving them one signature and one
    /// lifetime would let a caller obtain the second by asking for the first.
    ///
    /// It is limited to reads on purpose. A pre-signed write is a URL that
    /// **overwrites an object**, valid for its whole TTL, to whoever it leaks to.
    /// Nothing in a scan plan needs one.
    ///
    /// [`sign`]: RequestSigner::sign
    ///
    /// # Errors
    ///
    /// [`SigningError`] when no signer serves this location, the URL cannot be
    /// built, or the server's own credentials could not be used.
    async fn presign_get(
        &self,
        uri: &str,
        region: &str,
        expires_in: Duration,
    ) -> Result<String, SigningError>;

    /// Storage locations this signer will sign for, as prefixes.
    ///
    /// The *only* scope question a signer answers. A second one — "does this
    /// signer serve this storage service?" — would be redundant: the prefix list
    /// already carries the scheme, so a signer built for S3 and asked about a
    /// `gs://` table fails containment. Two overlapping answers to one question
    /// is one more than can be kept consistent.
    ///
    /// The same rule vending follows: an empty list signs for nothing. A signer
    /// that signed for any location its own credentials could reach would be the
    /// confused deputy `location` exists to prevent, one layer down — and worse
    /// here than in vending, because a signature is minted per request and would
    /// never look like a misconfiguration.
    fn allowed_prefixes(&self) -> &[String];
}

/// A signer that signs nothing, and says so.
///
/// The default. A deployment that has not configured remote signing answers
/// `501` on the sign endpoint rather than `500`, and `/v1/config` does not
/// advertise the endpoint at all.
#[derive(Debug, Clone, Default)]
pub struct NoopRequestSigner;

#[async_trait]
impl RequestSigner for NoopRequestSigner {
    async fn sign(&self, _request: SignRequest<'_>) -> Result<SignedRequest, SigningError> {
        Err(SigningError::NotConfigured)
    }

    async fn presign_get(
        &self,
        _uri: &str,
        _region: &str,
        _expires_in: Duration,
    ) -> Result<String, SigningError> {
        Err(SigningError::NotConfigured)
    }

    fn allowed_prefixes(&self) -> &[String] {
        &[]
    }
}

// ============================================================================
// AWS SigV4
// ============================================================================

#[cfg(feature = "remote-signing")]
mod sigv4 {
    use super::{HeaderMultiMap, RequestSigner, SignRequest, SignedRequest, SigningError};
    use async_trait::async_trait;
    use aws_credential_types::provider::ProvideCredentials;
    use aws_sigv4::http_request::{
        PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SignatureLocation,
        SigningSettings, UriPathNormalizationMode, sign as aws_sign,
    };
    use aws_sigv4::sign::v4;
    use std::time::{Duration, SystemTime};

    /// Whether a header the client will send goes into the signature.
    ///
    /// SigV4 requires `host`, `content-type`, `content-md5` and every `x-amz-*`
    /// header, and S3 refuses a request with an `x-amz-*` header its signature
    /// does not cover. Everything else — `range`, `user-agent`,
    /// `amz-sdk-invocation-id` — may be rewritten on a retry or by a proxy, and
    /// signing it only makes requests fail that would have been fine.
    ///
    /// Left out although S3 acts on them, because this signer supplies them:
    /// `host`, which comes from the URI that was authorized and never from a
    /// header beside it, since it decides which bucket S3 reads; and the three
    /// `x-amz-*` headers it adds with values of its own.
    fn is_signed(name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        match name.as_str() {
            "content-type" | "content-md5" => true,
            "x-amz-date" | "x-amz-content-sha256" | "x-amz-security-token" => false,
            other => other.starts_with("x-amz-"),
        }
    }

    /// AWS SigV4 signer for S3 and S3-compatible storage.
    pub struct AwsSigV4Signer {
        credentials: aws_credential_types::provider::SharedCredentialsProvider,
        allowed_prefixes: Vec<String>,
    }

    impl std::fmt::Debug for AwsSigV4Signer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AwsSigV4Signer")
                .field("allowed_prefixes", &self.allowed_prefixes)
                .finish_non_exhaustive()
        }
    }

    impl AwsSigV4Signer {
        /// Builds a signer over the ambient AWS credential chain.
        ///
        /// The chain is the same one the STS provider uses, so a deployment that
        /// can vend can also sign, with no second set of secrets to configure.
        pub async fn new(region: impl Into<String>, allowed_prefixes: Vec<String>) -> Self {
            let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
                .region(aws_config::Region::new(region.into()))
                .load()
                .await;

            Self {
                credentials: config.credentials_provider().unwrap_or_else(|| {
                    aws_credential_types::provider::SharedCredentialsProvider::new(NoCredentials)
                }),
                allowed_prefixes,
            }
        }

        /// Builds a signer over an explicit credentials provider.
        pub fn with_credentials(
            credentials: aws_credential_types::provider::SharedCredentialsProvider,
            allowed_prefixes: Vec<String>,
        ) -> Self {
            Self {
                credentials,
                allowed_prefixes,
            }
        }
    }

    /// A provider that has nothing, so that a misconfigured deployment fails at
    /// the first signature with a message rather than at startup with a panic.
    #[derive(Debug)]
    struct NoCredentials;

    impl ProvideCredentials for NoCredentials {
        fn provide_credentials<'a>(
            &'a self,
        ) -> aws_credential_types::provider::future::ProvideCredentials<'a>
        where
            Self: 'a,
        {
            aws_credential_types::provider::future::ProvideCredentials::ready(Err(
                aws_credential_types::provider::error::CredentialsError::not_loaded(
                    "no AWS credentials are available to sign with",
                ),
            ))
        }
    }

    #[async_trait]
    impl RequestSigner for AwsSigV4Signer {
        async fn sign(&self, request: SignRequest<'_>) -> Result<SignedRequest, SigningError> {
            let credentials = self
                .credentials
                .provide_credentials()
                .await
                .map_err(|e| SigningError::Failed(format!("no usable AWS credentials: {e}")))?;
            let identity = credentials.into();

            let mut settings = SigningSettings::default();
            // `Single` matches what the AWS SDKs do for S3: the object key in the
            // path is already percent-encoded by the client, and encoding it a
            // second time would sign a different key than the one requested.
            settings.percent_encoding_mode = PercentEncodingMode::Single;
            // Off, for the same reason and with the same consequence for getting
            // it wrong. SigV4 normalizes `.` and `..` out of the path before
            // canonicalising it — for every service except S3, where the path
            // *is* the object key and `a/./b` and `a/b` are two different
            // objects. The default is on, and the AWS SDK's own S3 client turns
            // it off; leaving it on signs a canonical request over a key S3 will
            // not compute, and the only symptom is `SignatureDoesNotMatch`.
            //
            // It also has to agree with `catalog::v1::sign`, which resolves the
            // URI through a URL parser that *does* normalize, and then signs
            // that normalized form. One canonical spelling, checked and signed.
            settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
            settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;

            let params = v4::SigningParams::builder()
                .identity(&identity)
                .region(request.region)
                .name("s3")
                .time(SystemTime::now())
                .settings(settings)
                .build()
                .map_err(|e| SigningError::Failed(format!("invalid signing parameters: {e}")))?
                .into();

            // A body is signed only when the client sent one — which it does
            // exactly for `DeleteObjects`, whose keys live in the body and
            // therefore have to be covered by the signature. Everything else is
            // an unsigned payload, because the catalog never sees the bytes an
            // engine is about to upload.
            let body = match request.body {
                Some(body) => SignableBody::Bytes(body.as_bytes()),
                None => SignableBody::UnsignedPayload,
            };

            let headers: Vec<(String, String)> = request
                .headers
                .iter()
                .filter(|(name, _)| is_signed(name))
                .flat_map(|(name, values)| {
                    values
                        .iter()
                        .map(move |value| (name.clone(), value.clone()))
                })
                .collect();

            let signable = SignableRequest::new(
                request.method,
                request.uri,
                headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                body,
            )
            .map_err(|e| SigningError::Unsignable(format!("{e}")))?;

            let (instructions, _signature) = aws_sign(signable, &params)
                .map_err(|e| SigningError::Failed(format!("{e}")))?
                .into_parts();

            let mut signed: HeaderMultiMap = HeaderMultiMap::new();
            for (name, value) in instructions.headers() {
                signed.insert(name.to_string(), vec![value.to_string()]);
            }

            // Query-string signing is not used here — `SigningSettings` defaults
            // to header signing — so there are no parameters to fold into the
            // URI and it goes back exactly as it arrived.
            debug_assert!(instructions.params().is_empty());

            Ok(SignedRequest {
                uri: request.uri.to_string(),
                headers: signed,
            })
        }

        async fn presign_get(
            &self,
            uri: &str,
            region: &str,
            expires_in: Duration,
        ) -> Result<String, SigningError> {
            let credentials = self
                .credentials
                .provide_credentials()
                .await
                .map_err(|e| SigningError::Failed(format!("no usable AWS credentials: {e}")))?;
            let identity = credentials.into();

            let mut settings = SigningSettings::default();
            settings.percent_encoding_mode = PercentEncodingMode::Single;
            settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
            // The authorisation moves into the query string, which is what makes
            // the URL fetchable on its own. `expires_in` only applies here: a
            // header signature is bounded by the request it is attached to.
            settings.signature_location = SignatureLocation::QueryParams;
            settings.expires_in = Some(expires_in);
            // A pre-signed GET carries no body, and demanding a payload checksum
            // would make the client send a header it has no way to know.
            settings.payload_checksum_kind = PayloadChecksumKind::NoHeader;

            let params = v4::SigningParams::builder()
                .identity(&identity)
                .region(region)
                .name("s3")
                .time(SystemTime::now())
                .settings(settings)
                .build()
                .map_err(|e| SigningError::Failed(format!("invalid signing parameters: {e}")))?
                .into();

            let signable = SignableRequest::new(
                "GET",
                uri,
                std::iter::empty(),
                SignableBody::UnsignedPayload,
            )
            .map_err(|e| SigningError::Unsignable(format!("{e}")))?;

            let (instructions, _signature) = aws_sign(signable, &params)
                .map_err(|e| SigningError::Failed(format!("{e}")))?
                .into_parts();

            // Query-string signing puts everything in `params`; the URL is the
            // object's URI with those appended. A pre-signed URL with no
            // parameters would be an unsigned URL that looks signed.
            let params = instructions.params();
            if params.is_empty() {
                return Err(SigningError::Failed(
                    "signing produced no query parameters, so the URL would not be signed"
                        .to_string(),
                ));
            }

            let mut url = reqwest::Url::parse(uri)
                .map_err(|e| SigningError::Unsignable(format!("not a URL: {e}")))?;
            {
                let mut query = url.query_pairs_mut();
                for (name, value) in params {
                    query.append_pair(name, value);
                }
            }
            Ok(url.to_string())
        }

        fn allowed_prefixes(&self) -> &[String] {
            &self.allowed_prefixes
        }
    }
}

#[cfg(feature = "remote-signing")]
pub use sigv4::AwsSigV4Signer;

#[cfg(all(test, feature = "remote-signing"))]
mod presign_tests {
    use super::*;
    use aws_credential_types::Credentials;
    use aws_credential_types::provider::SharedCredentialsProvider;

    fn signer() -> AwsSigV4Signer {
        AwsSigV4Signer::with_credentials(
            SharedCredentialsProvider::new(Credentials::for_tests()),
            vec!["s3://wh".to_string()],
        )
    }

    /// A pre-signed URL carries its whole authorisation in the query string —
    /// that is what makes it fetchable with no headers, and what makes it a
    /// bearer token with a lifetime.
    #[tokio::test]
    async fn a_presigned_url_carries_its_authorisation_in_the_query_string() {
        let url = signer()
            .presign_get(
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/f.parquet",
                "eu-west-1",
                Duration::from_secs(900),
            )
            .await
            .expect("signs");

        let parsed = reqwest::Url::parse(&url).expect("a URL");
        let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();

        assert_eq!(
            params.get("X-Amz-Algorithm").map(String::as_str),
            Some("AWS4-HMAC-SHA256"),
            "{url}"
        );
        assert_eq!(
            params.get("X-Amz-Expires").map(String::as_str),
            Some("900"),
            "the TTL is the whole difference from a header signature: {url}"
        );
        assert!(params.contains_key("X-Amz-Signature"), "{url}");
        assert!(params.contains_key("X-Amz-Credential"), "{url}");
        assert!(params.contains_key("X-Amz-Date"), "{url}");

        // The object it names must survive untouched, or the URL fetches
        // something other than the file the plan selected.
        assert_eq!(parsed.path(), "/db/t/data/f.parquet", "{url}");
    }

    /// The host decides which bucket S3 reads, and the caller of this primitive
    /// checked the one in the URI. A `Host` the client names beside it would be
    /// signed in its place.
    #[tokio::test]
    async fn the_signed_host_is_the_one_in_the_uri() {
        let headers = HeaderMultiMap::from([
            (
                "Host".to_string(),
                vec!["other-bucket.s3.amazonaws.com".to_string()],
            ),
            ("User-Agent".to_string(), vec!["engine/1.0".to_string()]),
            ("Accept-Encoding".to_string(), vec!["identity".to_string()]),
            (
                "x-amz-storage-class".to_string(),
                vec!["STANDARD_IA".to_string()],
            ),
        ]);
        let sign = async |headers: &HeaderMultiMap| {
            signer()
                .sign(SignRequest {
                    method: "PUT",
                    uri: "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/f.parquet",
                    region: "eu-west-1",
                    headers,
                    body: None,
                })
                .await
                .expect("signs")
                .headers["authorization"][0]
                .clone()
        };

        let authorization = sign(&headers).await;
        assert!(
            authorization.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,"
            ),
            "only what the storage service acts on is signed: {authorization}"
        );

        let mut without_host = headers.clone();
        without_host.remove("Host");
        // Signatures carry the second they were made in; a pair that straddles
        // one differs for that reason alone.
        let same = {
            let mut same = false;
            for _ in 0..3 {
                same |= sign(&headers).await == sign(&without_host).await;
            }
            same
        };
        assert!(same, "a host the client names must not reach the signature");
    }

    /// A different TTL is a different signature, not the same one with a longer
    /// lease — the expiry is part of what is signed.
    #[tokio::test]
    async fn the_ttl_is_covered_by_the_signature() {
        let uri = "https://wh.s3.eu-west-1.amazonaws.com/db/t/f.parquet";
        let short = signer()
            .presign_get(uri, "eu-west-1", Duration::from_secs(60))
            .await
            .expect("signs");
        let long = signer()
            .presign_get(uri, "eu-west-1", Duration::from_secs(3600))
            .await
            .expect("signs");

        let sig = |url: &str| {
            reqwest::Url::parse(url)
                .expect("a URL")
                .query_pairs()
                .find(|(k, _)| k == "X-Amz-Signature")
                .map(|(_, v)| v.into_owned())
                .expect("a signature")
        };
        assert_ne!(sig(&short), sig(&long));
    }

    /// Signing for one region and fetching in another does not verify, so the
    /// region has to reach the signature rather than only the host.
    #[tokio::test]
    async fn the_region_is_covered_by_the_signature() {
        let uri = "https://wh.s3.eu-west-1.amazonaws.com/db/t/f.parquet";
        let eu = signer()
            .presign_get(uri, "eu-west-1", Duration::from_secs(900))
            .await
            .expect("signs");
        let us = signer()
            .presign_get(uri, "us-east-1", Duration::from_secs(900))
            .await
            .expect("signs");
        assert_ne!(eu, us);
        assert!(eu.contains("eu-west-1"), "{eu}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_default_signer_signs_nothing() {
        let signer = NoopRequestSigner;
        assert!(signer.allowed_prefixes().is_empty());

        let headers = HeaderMultiMap::new();
        let err = signer
            .sign(SignRequest {
                method: "GET",
                uri: "https://bucket.s3.eu-west-1.amazonaws.com/wh/t/data.parquet",
                region: "eu-west-1",
                headers: &headers,
                body: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SigningError::NotConfigured));
    }
}

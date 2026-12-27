//! `POST /v1/{prefix}/namespaces/{namespace}/tables/{table}/sign`
//!
//! Remote signing: the engine holds no storage credential, and every object
//! request it wants to make is authorized here and signed individually.
//!
//! # What has to be true before a signature is minted
//!
//! 1. The caller may `Read` the table (and `Update` it, for anything mutating).
//! 2. The table carries no row filter or column mask. This endpoint signs a URI
//!    the *client* chose, so it confines to the table and not to the subset a
//!    filter permits. Such a table is delegated through its scan plan instead,
//!    where the permitted set is known
//!    ([`restrictions`](super::restrictions)).
//! 3. The request is one of the operations this endpoint knows how to
//!    authorize.
//! 4. Every location the request touches is inside the table's own location.
//!
//! The last two are what this module is mostly about, because neither is
//! reliably in the path.
//!
//! # The operation is not the method
//!
//! S3 dispatches on a *sub-resource* in the query string, so one `PUT` to one
//! key is `PutObject`, `PutObjectAcl`, `PutObjectTagging` or `RestoreObject`
//! depending on a parameter a location check never reads. Only the first writes
//! data: `PUT …/f.parquet?acl` with `x-amz-acl: public-read` is inside the table
//! location, passes every containment check, and publishes the object to the
//! internet.
//!
//! So the signed set is an **allowlist** (`OPERATIONS`), and each entry closes
//! what the operation may carry: its query parameters and its `x-amz-*` headers.
//! S3 keeps adding both — `?renameObject` arrived long after `?acl` — and a
//! refusal list signs each new one unread until somebody notices.
//!
//! # The host is part of the address
//!
//! S3 finds the bucket in the host, and takes a host it does not know as the
//! *name* of a bucket. So `https://private-bucket/wh/db/t/x` is bucket `wh` read
//! as path style and `private-bucket` as S3 reads it. Only AWS's own S3 hosts and
//! the configured endpoint are read at all, and the signature covers the host of
//! the URI that was checked, never a `Host` header the client sent beside it.
//!
//! # The locations are not always in the path
//!
//! `DeleteObjects` puts its keys in an XML body and `ListObjectsV2` its prefix
//! in the query string; both address the *bucket*, so reading only the path
//! would authorize them against all of it.
//!
//! `CopyObject` puts its *source* in a header. `PUT …/mytable/data/x.parquet`
//! with `x-amz-copy-source: /other-bucket/secrets/private.parquet` has a
//! destination inside the caller's own table, and asks S3 to fill it with an
//! object the caller may not read, fetched with this server's storage role. The
//! caller then reads its own table back, within policy. Signing only the
//! destination therefore buys a read of everything that role reaches, so the
//! source is confined exactly like the destination.
//!
//! Anything this module cannot resolve to a location, or to an operation it
//! recognises, is refused: unrecognised is not permitted.

use std::collections::BTreeMap;

use axum::{
    extract::State,
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use super::extract::{Json, TablePath};
use super::guard::{self, Target};
use crate::app::AppState;
use crate::auth::{Action, AuthenticatedPrincipal, RequestFacts};
use crate::credentials::{HeaderMultiMap, SignRequest, SigningError};
use crate::error::{AppError, Result};
use crate::names::percent_encode;

/// Largest `DeleteObjects` body accepted, in bytes.
///
/// S3 takes a thousand keys of up to 1024 bytes in one call; this fits them with
/// the markup around them.
const MAX_BODY: usize = 2 * 1024 * 1024;

/// `RemoteSignRequest`.
#[derive(Debug, Deserialize)]
pub struct RemoteSignRequest {
    /// Region the client will send the request to.
    #[serde(default)]
    pub region: String,
    /// Full request URI.
    pub uri: String,
    /// HTTP method.
    pub method: String,
    /// Headers the client will send.
    #[serde(default)]
    pub headers: HeaderMultiMap,
    /// Signer properties, echoed from `remote-signing-config`. Unused here.
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
    /// Body, sent only for `DeleteObjects`.
    #[serde(default)]
    pub body: Option<String>,
    /// Storage provider. Defaults to `s3` for backwards compatibility.
    #[serde(default)]
    pub provider: Option<String>,
}

/// `RemoteSignResult`.
#[derive(Debug, Serialize)]
pub struct RemoteSignResponse {
    /// URI the client should send the request to.
    pub uri: String,
    /// Headers to add to the request.
    pub headers: HeaderMultiMap,
}

/// What a signed request does, in the vocabulary policy speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignedOp {
    /// Reads an object, or lists a prefix.
    Read,
    /// Writes or deletes an object.
    Write,
}

/// The locations a request touches, and how they must be contained.
#[derive(Debug, PartialEq, Eq)]
struct Addressed {
    /// The request URI as this endpoint read it, and the only one it will sign.
    ///
    /// # Why the caller's own spelling is not signed back
    ///
    /// Every location below is derived from a URI parsed with a URL parser, and
    /// a URL parser *resolves* the path: `.` and `..` segments are removed, and
    /// under a special scheme a backslash is a path separator. So
    /// `…/other/../wh/db/t/x` and `…/other\..\..\wh\db\t\x` both read here as
    /// `…/wh/db/t/x` — squarely inside the table — while S3 takes the raw path
    /// literally and would act on a key under `other/`. Containment would have
    /// passed on a string the request never used, which is the same hazard as a
    /// query parameter sent twice, one layer down.
    ///
    /// Refusing every URI a parser would rewrite is the wrong shape of answer:
    /// it turns an ordinary key carrying an unusual byte into a `400` for no
    /// safety gained. What has to hold is that the string checked, the string
    /// signed and the string handed back are **one string** — so a client that
    /// sends S3 anything else is refused by S3 itself, and containment is
    /// enforced rather than blacklisted.
    uri: String,
    /// `s3://bucket/key` for each object, or the single prefix of a listing.
    locations: Vec<String>,
    /// True when `locations` are list prefixes rather than object keys.
    ///
    /// S3 matches a list prefix as a raw string, so `…/t` also returns the keys
    /// of `…/t2`. A prefix therefore has to sit strictly *inside* the table
    /// location, where an object key may equal it.
    prefixes: bool,
}

/// A custom S3 endpoint: MinIO, Ceph, R2 or a private AWS endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageEndpoint {
    /// Scheme, host and port, without a trailing slash.
    url: reqwest::Url,
    /// Whether the bucket goes in the host (`bucket.host/key`) rather than in
    /// the path (`host/bucket/key`).
    virtual_host: bool,
}

impl StorageEndpoint {
    /// Reads a configured endpoint. A bare host means HTTPS.
    ///
    /// # Errors
    ///
    /// [`AppError::Internal`] for anything but a scheme, a host and a port. An
    /// endpoint read approximately would refuse every request, or sign for a
    /// host nobody configured.
    pub fn parse(configured: &str, virtual_host: bool) -> Result<Self> {
        let configured = configured.trim();
        let spelled = if configured.contains("://") {
            configured.to_string()
        } else {
            format!("https://{configured}")
        };
        reqwest::Url::parse(&spelled)
            .ok()
            .filter(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some_and(|host| !host.is_empty())
                    && url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && !has_userinfo(url)
            })
            .map(|url| Self { url, virtual_host })
            .ok_or_else(|| {
                AppError::Internal(format!(
                    "The S3 endpoint '{configured}' is not of the form 'http://host:port' or \
                     'https://host:port'."
                ))
            })
    }

    /// Where `url` carries its bucket, or `None` when it is not this endpoint.
    ///
    /// `bucket.host` is accepted only when the configuration says this endpoint
    /// serves it. One that does not reads the bucket from the path whatever the
    /// host says, so taking it from the host would check one bucket and sign for
    /// another.
    fn bucket_in(&self, url: &reqwest::Url) -> Option<BucketIn> {
        if url.port_or_known_default() != self.url.port_or_known_default() {
            return None;
        }
        let (host, own) = (url.host_str()?, self.url.host_str()?);
        if host == own {
            return Some(BucketIn::Path);
        }
        let bucket = host.strip_suffix(own)?.strip_suffix('.')?;
        (self.virtual_host && !bucket.is_empty()).then(|| BucketIn::Host(bucket.to_string()))
    }
}

/// Where a request URL carries its bucket.
#[derive(Debug, PartialEq, Eq)]
enum BucketIn {
    /// `bucket.host/key`, with the bucket.
    Host(String),
    /// `host/bucket/key`.
    Path,
}

/// Whether a URL names a user or a password.
fn has_userinfo(url: &reqwest::Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// Everything the endpoint needs to know about how storage is addressed.
#[derive(Debug, Clone)]
pub struct SigningEndpointConfig {
    /// Whether the endpoint is served at all.
    pub enabled: bool,
    /// A custom S3 endpoint. Without one, only AWS's own hosts are signed for.
    pub endpoint: Option<StorageEndpoint>,
    /// Region used when a client sends none.
    pub region: String,
    /// How long a pre-signed URL in a scan plan stays valid.
    ///
    /// Short on purpose. A pre-signed URL carries its authorisation *in the
    /// string*, so within its lifetime it is replayable by whoever holds it —
    /// unlike a signature from this endpoint, which is minted for one request a
    /// caller is making now. The TTL is the whole of the difference, so the
    /// default is minutes rather than hours.
    pub presign_ttl: std::time::Duration,
}

/// The region AWS itself falls back to.
const DEFAULT_REGION: &str = "us-east-1";

impl SigningEndpointConfig {
    /// Reads `[credentials.signing]`, taking what it leaves out from the
    /// properties this server reaches the same store with.
    ///
    /// # Errors
    ///
    /// [`AppError::Internal`] for an endpoint that is not a scheme, host and port.
    pub fn new(
        config: &crate::config::server_config::SigningConfig,
        storage: &std::collections::HashMap<String, String>,
        aws_region: Option<&str>,
    ) -> Result<Self> {
        let path_style = config.path_style.unwrap_or_else(|| {
            storage
                .get("s3.path-style-access")
                .is_none_or(|value| !value.trim().eq_ignore_ascii_case("false"))
        });
        let region = [
            config.region.as_deref(),
            storage.get("s3.region").map(String::as_str),
            aws_region,
        ]
        .into_iter()
        .flatten()
        .find(|region| !region.trim().is_empty());

        Ok(Self {
            enabled: config.enabled,
            endpoint: config
                .endpoint
                .as_ref()
                .or_else(|| storage.get("s3.endpoint"))
                .map(|endpoint| StorageEndpoint::parse(endpoint, !path_style))
                .transpose()?,
            region: region.unwrap_or(DEFAULT_REGION).to_string(),
            presign_ttl: std::time::Duration::from_secs(config.presign_ttl_seconds),
        })
    }
}

impl Default for SigningEndpointConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            region: DEFAULT_REGION.to_string(),
            presign_ttl: std::time::Duration::from_secs(900),
        }
    }
}

/// The URL an `s3://bucket/key` location is fetched at — HTTPS, unless the
/// configured endpoint said `http://`.
///
/// The inverse of what this endpoint does to a client's URI, and it has to agree
/// with it: a plan hands back a URL the client fetches directly, so a spelling
/// this server would not itself recognise is one nothing can verify later.
///
/// Three shapes, decided by configuration rather than guessed:
///
/// - a custom endpoint, `https://host/bucket/key`, which is MinIO and most
///   S3-compatible stores;
/// - a custom endpoint with virtual hosts, `https://bucket.host/key`;
/// - no custom endpoint — AWS's own `https://bucket.s3.region.amazonaws.com/key`.
///
/// `None` for anything that is not an object in S3, because that is the only
/// store this server can pre-sign for.
pub fn object_url(location: &str, region: &str, config: &SigningEndpointConfig) -> Option<String> {
    let (bucket, key) = crate::location::split_s3(location)?;
    if key.is_empty() {
        return None;
    }

    // Each segment is encoded on its own: `/` separates keys and must survive,
    // everything else that is not URL-safe must not.
    let encoded: String = key
        .split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/");

    Some(match &config.endpoint {
        Some(endpoint) => {
            let (scheme, host) = (endpoint.url.scheme(), endpoint.url.host_str()?);
            let port = endpoint.url.port().map(|port| format!(":{port}"));
            let port = port.unwrap_or_default();
            if endpoint.virtual_host {
                format!("{scheme}://{bucket}.{host}{port}/{encoded}")
            } else {
                format!("{scheme}://{host}{port}/{bucket}/{encoded}")
            }
        }
        // China is a partition of its own, with its own domain.
        None if region.starts_with("cn-") => {
            format!("https://{bucket}.s3.{region}.amazonaws.com.cn/{encoded}")
        }
        None => format!("https://{bucket}.s3.{region}.amazonaws.com/{encoded}"),
    })
}

/// What `LoadTableResult` tells a client about remote signing.
///
/// Present only when the client asked for `remote-signing` and this deployment
/// offers it — the spec makes signing something a client opts into, and a
/// response that switched it on unasked would send every object read through a
/// server the client had not planned to depend on.
///
/// Three keys go into `config` rather than one because clients disagree about
/// which activates signing: Java reads `s3.remote-signing-enabled`, PyIceberg
/// reads `s3.signer`, and both resolve `s3.signer.endpoint` against the catalog
/// URI. `remote-signing-config` alongside them is the current spelling, which
/// newer clients prefer and older ones ignore.
pub fn signing_config_for(namespace: &iceberg::NamespaceIdent, table: &str) -> RemoteSigningConfig {
    RemoteSigningConfig {
        endpoint: crate::names::table_path(namespace, table, "sign"),
        properties: BTreeMap::new(),
        headers: HeaderMultiMap::new(),
    }
}

/// `RemoteSigningConfig`, plus the endpoint the deprecated properties name.
#[derive(Debug, Clone, Serialize)]
pub struct RemoteSigningConfig {
    /// Relative path of this table's sign endpoint.
    #[serde(skip)]
    pub endpoint: String,
    /// Static properties the client must echo in every sign request.
    pub properties: BTreeMap<String, String>,
    /// Static headers the client must send to the sign endpoint.
    pub headers: HeaderMultiMap,
}

/// `POST …/tables/{table}/sign`
///
/// # Errors
///
/// - `501` when this deployment does not offer remote signing.
/// - `404`/`403` per [`guard`], for a table the caller cannot see or use.
/// - `400` for a URI, method or body this endpoint cannot resolve to a location.
/// - `403` when the request reaches outside the table, or the table is under
///   row or column policy.
/// - `503` when the signature itself could not be produced.
pub async fn sign_request(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    table: TablePath,
    Json(payload): Json<RemoteSignRequest>,
) -> Result<Response> {
    if !state.signing.enabled {
        return Err(AppError::NotSupported(
            "This catalog does not offer remote signing. Request `vended-credentials` \
             instead, or configure [credentials.signing]."
                .to_string(),
        ));
    }

    // `s3` is the only provider the spec defines a signature for, and an absent
    // value means `s3` for backwards compatibility.
    if let Some(provider) = payload.provider.as_deref()
        && !provider.eq_ignore_ascii_case("s3")
    {
        return Err(AppError::BadRequest(format!(
            "Remote signing is implemented for the 's3' provider only, not '{provider}'."
        )));
    }

    if payload.body.as_ref().is_some_and(|b| b.len() > MAX_BODY) {
        return Err(AppError::BadRequest(format!(
            "Request body to sign is larger than {MAX_BODY} bytes."
        )));
    }

    let method = payload.method.trim().to_ascii_uppercase();
    let (namespace, name) = (table.namespace(), table.name());

    let authorized = guard::authorize(
        &state,
        &principal,
        &request,
        namespace,
        Target::Table(name),
        Action::Read,
    )
    .await?;

    // Before every refusal below, so each of them records *what* was refused.
    // Only parsing of a body the caller already sent, and after the
    // authorization above, so nothing is done for a caller not permitted here.
    let (addressed, operation) = resolve(&method, &payload, &state.signing)?;

    // Same rule as vending: a signature says "this object may be read", which is
    // every row and every column in it.
    if !authorized.obligations.is_empty() {
        record_signature(&state, &authorized, operation, &addressed, false)?;
        return Err(AppError::Forbidden(format!(
            "Policy attaches restrictions to this table ({}), and a signed request cannot \
             express them. Signing is withheld rather than granting access wider than \
             policy allows.",
            authorized.obligations.describe()
        )));
    }

    // A signature that writes grants write access to the warehouse, so the
    // decision behind it is recorded like any other mutation — see
    // `Authorized::also_permits`. Asked speculatively, a signed `DeleteObjects`
    // over every data file in a table and a signed `GET` of one of them would
    // leave the same two records.
    if operation == SignedOp::Write && !authorized.also_permits(&state, Action::Update).await? {
        record_signature(&state, &authorized, operation, &addressed, false)?;
        return Err(AppError::Forbidden(format!(
            "Not permitted to write table '{}.{}'",
            namespace.join("."),
            name
        )));
    }

    let table_location = state
        .catalog
        .load_table(&iceberg::TableIdent::new(
            namespace.clone(),
            name.to_string(),
        ))
        .await?
        .metadata()
        .location()
        .to_string();

    if !signs_for(&state, namespace, &table_location).await {
        record_signature(&state, &authorized, operation, &addressed, false)?;
        return Err(AppError::Forbidden(
            "This catalog does not sign requests for the storage this table lives in.".to_string(),
        ));
    }

    if let Err(refused) = confine(&addressed, &table_location) {
        // A request that reached outside its table is the most interesting thing
        // this endpoint sees; without a record the attempt is visible only in
        // whatever the client chose to report.
        record_signature(&state, &authorized, operation, &addressed, false)?;
        return Err(refused);
    }

    // Signed *before* the record that says a signature was issued, which is the
    // opposite of the order every mutation here uses, for a reason that only
    // applies to this one.
    //
    // A catalog mutation is durable the moment it happens, so it has to be
    // recorded first or a failed record leaves an unrecorded change. A signature
    // is not: it is a string in this process, and a caller that never receives
    // it received nothing. So minting it first costs no grant — the failure
    // paths below and the fail-closed record after both return an error and drop
    // it on the floor — and it buys a trail that does not claim a signature the
    // signer then failed to produce. The trail never describes
    // something that did not happen; recording first broke that in the quiet
    // direction, by over-reporting a grant.
    let signed = state
        .request_signer
        .sign(SignRequest {
            method: &method,
            // Not `payload.uri`: the containment check above ran on the parsed
            // URI, so the signature has to be over that same spelling or the
            // check was performed on a string the request never used. See
            // `Addressed::uri`.
            uri: &addressed.uri,
            region: pick_region(&payload.region, &state.signing),
            headers: &payload.headers,
            body: payload.body.as_deref(),
        })
        .await
        .map_err(|e| match e {
            SigningError::NotConfigured => AppError::NotSupported(
                "This catalog does not offer remote signing for this storage service.".to_string(),
            ),
            SigningError::Unsignable(reason) => AppError::BadRequest(reason),
            SigningError::Failed(reason) => {
                tracing::warn!(error = %reason, "Failed to sign a storage request");
                AppError::ServiceUnavailable(
                    "The request could not be signed. Retrying is reasonable.".to_string(),
                )
            }
        })?;

    // Fail-closed for a write, and the signature is discarded rather than
    // returned if it cannot be recorded — so the grant does not outlive the
    // record that was supposed to describe it.
    record_signature(&state, &authorized, operation, &addressed, true)?;

    let mut response = (
        StatusCode::OK,
        axum::Json(RemoteSignResponse {
            uri: signed.uri,
            headers: signed.headers,
        }),
    )
        .into_response();

    // Clients cache a signature keyed on the request only when this says they
    // may. A read is stable enough to reuse; a write must be signed each time.
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static(match operation {
            SignedOp::Read => "private",
            SignedOp::Write => "no-cache",
        }),
    );

    Ok(response)
}

/// The region to sign for: the client's, or the configured fallback.
fn pick_region<'a>(requested: &'a str, config: &'a SigningEndpointConfig) -> &'a str {
    if !requested.trim().is_empty() {
        return requested;
    }
    &config.region
}

// ============================================================================
// Resolving what a request addresses
// ============================================================================

/// Where an operation finds the objects it touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Address {
    /// The key in the path.
    Object,
    /// The key in the path, and the one [`COPY_SOURCE_HEADER`] names.
    Copy,
    /// The bucket in the path; the keys in the body.
    Body,
    /// The bucket in the path; the prefix in the query string.
    Prefix,
}

/// One S3 operation this endpoint signs, and everything it may carry.
///
/// Names in `query` and `headers` ending in `*` match by prefix. Header names
/// here are without the `x-amz-` they all share.
struct Operation {
    /// S3's name for it.
    name: &'static str,
    methods: &'static [&'static str],
    address: Address,
    does: SignedOp,
    /// Parameters S3 tells this operation apart by. All must be present.
    selects: &'static [&'static str],
    /// Further parameters it may carry.
    query: &'static [&'static str],
    /// `x-amz-*` headers it may carry, beside [`COMMON_HEADERS`].
    headers: &'static [&'static str],
}

/// `x-amz-*` headers any request may carry: how it is authenticated, who pays
/// for it, and how an SDK describes itself. None changes what the request does.
const COMMON_HEADERS: &[&str] = &[
    "content-sha256",
    "date",
    "expected-bucket-owner",
    "request-payer",
    "sdk-checksum-algorithm",
    "security-token",
    "te",
    "user-agent",
];

/// Every operation this endpoint signs.
///
/// What is missing is missing on purpose. `x-amz-acl` and `x-amz-grant-*` hand
/// the object to somebody who never went through this catalog;
/// `x-amz-object-lock-*` and `x-amz-bypass-governance-retention` decide whether
/// the catalog can still purge it; `x-amz-rename-source` names a second object
/// under another key. A signature authorizes one request, never an unbounded set
/// of later ones.
const OPERATIONS: &[Operation] = &[
    Operation {
        name: "ListObjectsV2",
        methods: &["GET"],
        address: Address::Prefix,
        does: SignedOp::Read,
        selects: &["list-type"],
        query: &[
            "continuation-token",
            "delimiter",
            "encoding-type",
            "fetch-owner",
            "max-keys",
            "prefix",
            "start-after",
        ],
        headers: &["optional-object-attributes"],
    },
    Operation {
        name: "DeleteObjects",
        methods: &["POST"],
        address: Address::Body,
        does: SignedOp::Write,
        selects: &["delete"],
        query: &[],
        headers: &["checksum-*"],
    },
    Operation {
        name: "ListParts",
        methods: &["GET"],
        address: Address::Object,
        does: SignedOp::Read,
        selects: &["uploadId"],
        query: &["max-parts", "part-number-marker"],
        headers: &["server-side-encryption-customer-*"],
    },
    Operation {
        name: "GetObject",
        methods: &["GET", "HEAD"],
        address: Address::Object,
        does: SignedOp::Read,
        selects: &[],
        query: &[
            "partNumber",
            "response-cache-control",
            "response-content-disposition",
            "response-content-encoding",
            "response-content-language",
            "response-content-type",
            "response-expires",
            "versionId",
        ],
        headers: &["checksum-mode", "server-side-encryption-customer-*"],
    },
    Operation {
        name: "UploadPartCopy",
        methods: &["PUT"],
        address: Address::Copy,
        does: SignedOp::Write,
        selects: &["partNumber", "uploadId"],
        query: &[],
        headers: &[
            "copy-source*",
            "server-side-encryption-customer-*",
            "source-expected-bucket-owner",
        ],
    },
    Operation {
        name: "UploadPart",
        methods: &["PUT"],
        address: Address::Object,
        does: SignedOp::Write,
        selects: &["partNumber", "uploadId"],
        query: &[],
        headers: &[
            "checksum-*",
            "decoded-content-length",
            "server-side-encryption-customer-*",
            "trailer",
        ],
    },
    Operation {
        name: "CopyObject",
        methods: &["PUT"],
        address: Address::Copy,
        does: SignedOp::Write,
        selects: &[],
        query: &[],
        headers: &[
            "checksum-algorithm",
            "copy-source*",
            "meta-*",
            "metadata-directive",
            "server-side-encryption*",
            "source-expected-bucket-owner",
            "storage-class",
            "tagging",
            "tagging-directive",
        ],
    },
    Operation {
        name: "PutObject",
        methods: &["PUT"],
        address: Address::Object,
        does: SignedOp::Write,
        selects: &[],
        query: &[],
        headers: &[
            "checksum-*",
            "decoded-content-length",
            "meta-*",
            "server-side-encryption*",
            "storage-class",
            "tagging",
            "trailer",
        ],
    },
    Operation {
        name: "CreateMultipartUpload",
        methods: &["POST"],
        address: Address::Object,
        does: SignedOp::Write,
        selects: &["uploads"],
        query: &[],
        headers: &[
            "checksum-algorithm",
            "checksum-type",
            "meta-*",
            "server-side-encryption*",
            "storage-class",
            "tagging",
        ],
    },
    Operation {
        name: "CompleteMultipartUpload",
        methods: &["POST"],
        address: Address::Object,
        does: SignedOp::Write,
        selects: &["uploadId"],
        query: &[],
        headers: &[
            "checksum-*",
            "mp-object-size",
            "server-side-encryption-customer-*",
        ],
    },
    Operation {
        name: "AbortMultipartUpload",
        methods: &["DELETE"],
        address: Address::Object,
        does: SignedOp::Write,
        selects: &["uploadId"],
        query: &[],
        headers: &["if-match-initiated-time"],
    },
    Operation {
        name: "DeleteObject",
        methods: &["DELETE"],
        address: Address::Object,
        does: SignedOp::Write,
        selects: &[],
        query: &["versionId"],
        headers: &["if-match-last-modified-time", "if-match-size"],
    },
];

/// Whether `name` is in `list`, whose entries may end in `*`.
fn listed(list: &[&str], name: &str) -> bool {
    list.iter().any(|entry| match entry.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => *entry == name,
    })
}

impl Operation {
    /// The operation S3 will take a request for.
    ///
    /// The first entry whose selectors are all present, which is why an
    /// operation with selectors stands before the one without. Reading one too
    /// few is safe: the parameter that would have told them apart is then not on
    /// the operation's list, and [`Self::check`] refuses it.
    fn of(
        method: &str,
        url: &reqwest::Url,
        addresses_object: bool,
        copies: bool,
    ) -> Result<&'static Self> {
        OPERATIONS
            .iter()
            .find(|operation| {
                operation.methods.contains(&method)
                    && addresses_object
                        == matches!(operation.address, Address::Object | Address::Copy)
                    && copies == (operation.address == Address::Copy)
                    && operation
                        .selects
                        .iter()
                        .all(|name| url.query_pairs().any(|(key, _)| key == *name))
            })
            .ok_or_else(|| {
                AppError::BadRequest(format!(
                    "This {method} is not an S3 operation this endpoint signs. It signs {}.",
                    OPERATIONS
                        .iter()
                        .map(|operation| operation.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })
    }

    /// Refuses a request carrying anything the operation is not known to take.
    ///
    /// Matched as S3 matches: parameters case-sensitively, headers not. `x-id`
    /// names the operation for a log reader, and S3 ignores it.
    fn check(&self, url: &reqwest::Url, headers: &HeaderMultiMap) -> Result<()> {
        let refuse = |what: &str, name: &str| {
            Err(AppError::BadRequest(format!(
                "This endpoint does not sign a {} carrying the {what} '{name}': what it \
                 would do is not something a signature for this table can authorize.",
                self.name
            )))
        };
        for (name, _) in url.query_pairs() {
            if name != "x-id" && !listed(self.selects, &name) && !listed(self.query, &name) {
                return refuse("query parameter", &name);
            }
        }
        for name in headers.keys() {
            let lower = name.trim().to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("x-amz-")
                && !listed(COMMON_HEADERS, rest)
                && !listed(self.headers, rest)
            {
                return refuse("header", name);
            }
        }
        Ok(())
    }
}

/// Header naming the object a `CopyObject` or `UploadPartCopy` reads from.
const COPY_SOURCE_HEADER: &str = "x-amz-copy-source";

/// Refuses a query string that names any parameter twice.
///
/// # Why a repeat is a hole rather than an oddity
///
/// Everything below reads a parameter *once*: `delete` and `list-type` decide
/// which operation this is, and `prefix` is the only location a `ListObjectsV2`
/// has. A repeat splits that into two questions with two answers — which one
/// this endpoint checks, and which one S3 acts on — and the second is not
/// specified anywhere. `?list-type=2&prefix=wh/db/t/&prefix=` therefore reads as
/// a listing confined to one table here and, if S3 takes the last value, as a
/// listing of the whole bucket there. The containment check would have passed on
/// a string the request never used.
///
/// Every repeat is refused rather than only the parameters that are read today,
/// because the set that matters is the set S3 dispatches on, and that grows.
/// Nothing legitimate is lost: the AWS SDKs build these query strings, and none
/// of them emits a duplicate key. The refusal names the parameter, so a client
/// that somehow does can be fixed rather than guessed at.
///
/// # Errors
///
/// [`AppError::BadRequest`] naming the first repeated parameter.
fn reject_repeated_query_parameters(url: &reqwest::Url) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for (name, _) in url.query_pairs() {
        if !seen.insert(name.clone().into_owned()) {
            return Err(AppError::BadRequest(format!(
                "The query string names '{name}' more than once. Which value S3 acts on is \
                 not defined, so the parameter this endpoint authorized would not \
                 necessarily be the one that takes effect."
            )));
        }
    }
    Ok(())
}

/// Works out which locations a request touches, and whether it writes.
fn resolve(
    method: &str,
    payload: &RemoteSignRequest,
    config: &SigningEndpointConfig,
) -> Result<(Addressed, SignedOp)> {
    let url = reqwest::Url::parse(&payload.uri)
        .map_err(|e| AppError::BadRequest(format!("URI to sign is not a URL: {e}")))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(AppError::BadRequest(
            "URI to sign must be http or https".to_string(),
        ));
    }

    // A fragment is never sent to a server, so signing over one would sign a
    // string the client cannot reproduce — the same mismatch this whole section
    // is about, arriving from the other end. It names nothing S3 acts on, so
    // there is nothing to preserve by accepting it.
    if url.fragment().is_some() {
        return Err(AppError::BadRequest(
            "URI to sign carries a '#' fragment, which is never sent to the storage \
             service. The signature would cover a string the request cannot reproduce."
                .to_string(),
        ));
    }

    // A plus sign is itself to a URL parser and a space to some storage
    // services, so the object checked and the object reached could differ. Every
    // SDK escapes it.
    if url.path().contains('+') || url.query().is_some_and(|query| query.contains('+')) {
        return Err(AppError::BadRequest(
            "URI to sign carries a bare '+', which storage services read in two ways. Send \
             '%2B' for a plus sign and '%20' for a space."
                .to_string(),
        ));
    }

    // Before anything below reads a parameter, because each of them reads one
    // once and a repeat makes "the" value ambiguous.
    reject_repeated_query_parameters(&url)?;

    let (bucket, key) = split_bucket_and_key(&url, config)?;

    // The source of a server-side copy. Confined the same way the destination
    // is: the copy runs with this server's storage role, so an unconfined source
    // is an unconfined read of every bucket that role can reach.
    let copy_source = copy_source_location(&payload.headers)?;

    let operation = Operation::of(method, &url, !key.is_empty(), copy_source.is_some())?;
    operation.check(&url, &payload.headers)?;

    let locations = match operation.address {
        Address::Object | Address::Copy => std::iter::once(format!("s3://{bucket}/{key}"))
            .chain(copy_source)
            .collect(),
        Address::Body => {
            let body = payload.body.as_deref().ok_or_else(|| {
                AppError::BadRequest(
                    "A DeleteObjects request carries its keys in the body, and none was sent."
                        .to_string(),
                )
            })?;
            delete_keys(body)?
                .iter()
                .map(|key| format!("s3://{bucket}/{key}"))
                .collect()
        }
        Address::Prefix => {
            let prefix = url
                .query_pairs()
                .find(|(name, _)| name == "prefix")
                .map(|(_, value)| value.into_owned())
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "A listing must name the prefix it is scoped to, or it addresses the \
                         whole bucket."
                            .to_string(),
                    )
                })?;
            vec![format!("s3://{bucket}/{prefix}")]
        }
    };

    Ok((
        Addressed {
            // The one spelling of this request that anything downstream sees.
            // Taken from the parsed URL rather than from `payload.uri`, so the
            // locations above and the canonical request signed later are derived
            // from the same string — see `Addressed::uri`.
            uri: url.to_string(),
            locations,
            prefixes: operation.address == Address::Prefix,
        },
        operation.does,
    ))
}

/// Whether this server signs for a table of `namespace` at `location`.
///
/// Rustberg signs only for storage it manages. Two questions, because one of
/// them is not enough. The signer's prefixes say what this deployment
/// configured; the namespace's own warehouse says which of those this *table*
/// may live in. Without the second, a mount reporting a table whose location
/// points into this server's warehouse would be signed for, and that string is
/// the mount's to choose. See [`AppState::manages_storage_for`].
pub(super) async fn signs_for(
    state: &AppState,
    namespace: &iceberg::NamespaceIdent,
    location: &str,
) -> bool {
    crate::location::is_vendable(state.request_signer.allowed_prefixes(), location)
        && state.manages_storage_for(namespace, location).await
}

/// The object a `x-amz-copy-source` header names, as an `s3://` location.
///
/// The header is `/{bucket}/{key}` or `{bucket}/{key}`, percent-encoded, with an
/// optional `?versionId=…`. Anything else is refused: a source this cannot read
/// exactly is one it cannot confine, and an unconfined source is a read of every
/// bucket this server's storage role can reach.
///
/// # Errors
///
/// [`AppError::BadRequest`] for a header sent more than once, sent with more
/// than one value, or not of the shape above.
fn copy_source_location(headers: &HeaderMultiMap) -> Result<Option<String>> {
    let mut found: Option<&str> = None;
    for (name, values) in headers {
        if !name.eq_ignore_ascii_case(COPY_SOURCE_HEADER) {
            continue;
        }
        // Two values would be signed as two, and S3 would act on one of them.
        // Which one is not something this endpoint should be guessing about.
        if found.is_some() || values.len() != 1 {
            return Err(AppError::BadRequest(format!(
                "'{COPY_SOURCE_HEADER}' was sent more than once, so which object would be \
                 copied is undefined."
            )));
        }
        found = Some(values[0].as_str());
    }

    let Some(raw) = found else { return Ok(None) };

    // The version, if any, selects among an object's versions; it never changes
    // which object, so containment is decided without it.
    let path = raw.split('?').next().unwrap_or(raw).trim();
    let path = path.strip_prefix('/').unwrap_or(path);

    // Read in two ways, like one in the URI.
    if path.contains('+') {
        return Err(AppError::BadRequest(format!(
            "'{COPY_SOURCE_HEADER}' carries a bare '+'. Send '%2B' for a plus sign."
        )));
    }

    // Empty segments are kept: S3 keys are opaque, so `wh//t` is not `wh/t`, and
    // the source checked has to be the source S3 reads.
    let mut segments = Vec::new();
    for raw_segment in path.split('/') {
        let decoded = percent_decode(raw_segment)?;
        if decoded.contains('/') || decoded.contains('\\') || decoded.contains('\0') {
            return Err(AppError::BadRequest(format!(
                "'{COPY_SOURCE_HEADER}' has a segment that decodes into a separator."
            )));
        }
        segments.push(decoded);
    }

    let bucket = segments.remove(0);
    let key = segments.join("/");
    if bucket.is_empty() || key.is_empty() {
        return Err(AppError::BadRequest(format!(
            "'{COPY_SOURCE_HEADER}' must name a bucket and a key, as '/bucket/key'."
        )));
    }

    Ok(Some(format!("s3://{bucket}/{key}")))
}

/// Splits a request URL into `(bucket, key)`.
///
/// The key comes back percent-decoded, because containment is about the object
/// S3 will address rather than about how the client spelled it. A segment whose
/// decoding introduces a separator is refused: `%2F` hides a `/` from the URL
/// parser, so the path that was checked and the path that gets signed would be
/// two different things.
///
/// # Empty segments are kept for exactly the same reason
///
/// `https://bucket.s3.../​/wh/db/t/x` addresses the key `/wh/db/t/x`, which is
/// **not** under `wh/db/t`. Dropping the empty segment would hand containment
/// the key `wh/db/t/x` — squarely inside the table — while the signature covered
/// the one outside it. That is the same "checked one string, signed another"
/// failure the URI is canonicalised to prevent, arriving through the path
/// instead of through a parameter, and it is why
/// [`location::segments`](crate::location) preserves them too.
///
/// Exactly one leading empty segment is dropped, because [`reqwest::Url::path`]
/// always begins with `/` and that slash separates nothing.
fn split_bucket_and_key(
    url: &reqwest::Url,
    config: &SigningEndpointConfig,
) -> Result<(String, String)> {
    let bucket_in = match &config.endpoint {
        _ if has_userinfo(url) => None,
        Some(endpoint) => endpoint.bucket_in(url),
        None => aws_bucket_in(url),
    }
    .ok_or_else(|| {
        AppError::BadRequest(format!(
            "'{}' is not a host this catalog signs for. It signs for {}.",
            url.host_str().unwrap_or_default(),
            match &config.endpoint {
                Some(endpoint) => format!("the configured endpoint, {}", endpoint.url),
                None => "AWS S3; another S3 endpoint has to be named in \
                         `credentials.signing.endpoint`"
                    .to_string(),
            }
        ))
    })?;

    let path = url.path();
    let path = path.strip_prefix('/').unwrap_or(path);

    let mut segments: Vec<String> = Vec::new();
    if !path.is_empty() {
        for raw in path.split('/') {
            let decoded = percent_decode(raw)?;
            if decoded.contains('/') || decoded.contains('\\') || decoded.contains('\0') {
                return Err(AppError::BadRequest(
                    "URI to sign has a path segment that decodes into a separator.".to_string(),
                ));
            }
            segments.push(decoded);
        }
    }

    match bucket_in {
        BucketIn::Host(bucket) => Ok((bucket, segments.join("/"))),
        BucketIn::Path => {
            let bucket = match segments.split_first() {
                // An empty first segment means the URI begins `//`, so the
                // bucket position is blank and the key would silently absorb
                // whatever followed. Refused rather than guessed at.
                Some((first, rest)) if !first.is_empty() => {
                    let bucket = first.clone();
                    segments = rest.to_vec();
                    bucket
                }
                _ => {
                    return Err(AppError::BadRequest(
                        "URI to sign names no bucket.".to_string(),
                    ));
                }
            };
            Ok((bucket, segments.join("/")))
        }
    }
}

/// Where a URL of AWS's own carries its bucket, or `None` when it is not one of
/// S3's object endpoints.
///
/// The *last* label that names S3 separates the bucket from the endpoint, since a
/// bucket may be called `logs.s3.archive`. What follows it has to be a region, so
/// that the hosts S3 answers on for other purposes — access points, static
/// websites, the control plane — are refused instead of read as buckets.
fn aws_bucket_in(url: &reqwest::Url) -> Option<BucketIn> {
    // `port` is `None` for the scheme's own, which is the only one S3 has.
    if url.port().is_some() {
        return None;
    }
    let host = url.host_str()?;
    let rest = host
        .strip_suffix(".amazonaws.com")
        .or_else(|| host.strip_suffix(".amazonaws.com.cn"))?;

    let labels: Vec<&str> = rest.split('.').collect();
    let marker = labels
        .iter()
        .rposition(|label| *label == "s3" || label.starts_with("s3-"))?;
    let after = match &labels[marker + 1..] {
        ["dualstack", after @ ..] => after,
        after => after,
    };
    let is_s3 = match (labels[marker].strip_prefix("s3-"), after) {
        // `s3.amazonaws.com`, `s3-accelerate.amazonaws.com`
        (None | Some("accelerate"), []) => true,
        // `s3.eu-west-1`, `s3-fips.us-east-1`
        (None | Some("fips"), [region]) => is_region(region),
        // `s3-eu-west-1`, from before the dot
        (Some(region), []) => is_region(region),
        _ => false,
    };
    if !is_s3 {
        return None;
    }
    Some(match marker {
        0 => BucketIn::Path,
        _ => BucketIn::Host(labels[..marker].join(".")),
    })
}

/// Whether a host label has the shape of an AWS region: `eu-west-1`,
/// `us-gov-east-1`, `us-iso-west-1`.
fn is_region(label: &str) -> bool {
    let parts: Vec<&str> = label.split('-').collect();
    let [first, middle @ .., last] = parts.as_slice() else {
        return false;
    };
    first.len() == 2
        && !middle.is_empty()
        && middle
            .iter()
            .chain([first])
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase()))
        && !last.is_empty()
        && last.bytes().all(|b| b.is_ascii_digit())
}

/// Decodes percent-escapes in one path segment.
///
/// # Errors
///
/// [`AppError::BadRequest`] for a malformed escape or a result that is not
/// UTF-8. Both are refusals rather than lossy repairs: a key this cannot read
/// exactly is one it cannot authorize.
fn percent_decode(segment: &str) -> Result<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = bytes
                .get(index + 1..index + 3)
                .and_then(crate::predicate::hex_byte)
                .ok_or_else(|| {
                    AppError::BadRequest("URI to sign has a malformed escape.".to_string())
                })?;
            out.push(hex);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }

    String::from_utf8(out)
        .map_err(|_| AppError::BadRequest("URI to sign is not valid UTF-8.".to_string()))
}

// ============================================================================
// DeleteObjects body
// ============================================================================

/// The object keys a `DeleteObjects` body names.
///
/// # Why this is not an XML parser
///
/// The body is machine-generated by an AWS SDK and has exactly one shape:
///
/// ```xml
/// <Delete><Object><Key>db/t/data/f.parquet</Key></Object></Delete>
/// ```
///
/// Everything else is refused — comments, CDATA, doctypes, processing
/// instructions, numeric character references, attributes anywhere but the root
/// element, and any element that is not `Delete`, `Object`, `Key` or `Quiet`.
/// Refusing is safe: the client falls back to individual `DELETE` requests,
/// each of which is authorized on its own.
///
/// That restriction is the whole design. A general parser brings namespace and
/// attribute machinery this has no use for, and that machinery is where the
/// denial-of-service bugs in XML libraries live — reachable here through a body
/// a caller chooses. This scanner is linear in the body length and allocates
/// only the keys it returns.
///
/// # Errors
///
/// [`AppError::BadRequest`] for anything not of the shape above, and for a body
/// naming no objects.
fn delete_keys(body: &str) -> Result<Vec<String>> {
    let refuse = |why: &str| {
        AppError::BadRequest(format!(
            "DeleteObjects body could not be read ({why}). This endpoint accepts only the \
             plain `<Delete><Object><Key>…</Key></Object></Delete>` form."
        ))
    };

    let bytes = body.as_bytes();
    let mut at = 0usize;
    // The element names currently open, outermost first. Never deeper than
    // Delete → Object → Key.
    let mut open: Vec<&str> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    let mut root_closed = false;

    while at < bytes.len() {
        let Some(offset) = body[at..].find('<') else {
            // Trailing text outside any element must be whitespace.
            require_blank(&body[at..], &refuse)?;
            break;
        };

        let text = &body[at..at + offset];
        match open.last().copied() {
            Some("Key") => keys.push(decode_entities(text, &refuse)?),
            // Content of an element this endpoint does not read.
            Some("Quiet") | Some("VersionId") => {}
            _ => require_blank(text, &refuse)?,
        }

        at += offset;

        // `<?xml …?>` is the only thing outside an element that is not a tag,
        // and only before the root. Everything else beginning `<?` or `<!` —
        // comments, CDATA, doctypes — is refused rather than skipped.
        if body[at..].starts_with("<?") {
            if !open.is_empty() {
                return Err(refuse("a processing instruction inside an element"));
            }
            let close = body[at..]
                .find("?>")
                .ok_or_else(|| refuse("an unterminated declaration"))?;
            at += close + 2;
            continue;
        }
        if body[at..].starts_with("<!") {
            return Err(refuse("a comment, CDATA section or doctype"));
        }

        let close = body[at..]
            .find('>')
            .ok_or_else(|| refuse("an unterminated tag"))?;
        let tag = &body[at + 1..at + close];
        at += close + 1;

        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim();
            match open.pop() {
                Some(expected) if expected == name => {}
                _ => return Err(refuse("a mismatched closing tag")),
            }
            root_closed |= open.is_empty();
            continue;
        }

        // One root element, and nothing after it.
        if root_closed {
            return Err(refuse("content after the root element"));
        }

        let self_closing = tag.ends_with('/');
        let tag = tag.trim_end_matches('/').trim();
        let (name, attributes) = match tag.find(char::is_whitespace) {
            Some(index) => (&tag[..index], tag[index..].trim()),
            None => (tag, ""),
        };

        // The root may carry `xmlns`, which every SDK sends. Nothing else may
        // carry anything: an attribute on `Key` has no meaning here and would
        // only be a place to hide something this scanner does not read.
        if !attributes.is_empty() && !(open.is_empty() && name == "Delete") {
            return Err(refuse("an attribute on an element that takes none"));
        }

        let expected_depth = match name {
            "Delete" => 0,
            "Object" => 1,
            // `Quiet` sits beside `Object`; it changes the response shape and
            // names no key.
            "Quiet" => 1,
            "Key" | "VersionId" => 2,
            _ => return Err(refuse("an unexpected element")),
        };
        if open.len() != expected_depth {
            return Err(refuse("an element in the wrong place"));
        }

        if self_closing {
            root_closed |= open.is_empty();
        } else {
            open.push(name);
        }
    }

    if !open.is_empty() {
        return Err(refuse("an unclosed element"));
    }
    if keys.is_empty() {
        return Err(refuse("no objects"));
    }

    Ok(keys)
}

/// Refuses anything but whitespace between elements.
fn require_blank(text: &str, refuse: &impl Fn(&str) -> AppError) -> Result<()> {
    if text.trim().is_empty() {
        Ok(())
    } else {
        Err(refuse("text outside an element"))
    }
}

/// Resolves the five predefined entities, and refuses every other `&`.
///
/// Numeric character references are refused rather than decoded: a key
/// containing one is not something an SDK produces, and decoding is one more
/// place for the key that was authorized to differ from the key that was signed.
fn decode_entities(text: &str, refuse: &impl Fn(&str) -> AppError) -> Result<String> {
    if !text.contains('&') {
        return Ok(text.to_string());
    }

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let tail = &rest[index..];
        let (entity, resolved) = ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]
            .iter()
            .zip(['&', '<', '>', '"', '\''])
            .find(|(entity, _)| tail.starts_with(**entity))
            .ok_or_else(|| refuse("an entity reference this endpoint does not resolve"))?;
        out.push(resolved);
        rest = &tail[entity.len()..];
    }
    out.push_str(rest);
    Ok(out)
}

// ============================================================================
// Containment
// ============================================================================

/// Refuses a request that reaches outside `table_location`.
///
/// # Errors
///
/// [`AppError::Forbidden`] naming the first location that falls outside. The
/// table's own location is named too: the caller is permitted to read the table,
/// so it already knows where that is.
fn confine(addressed: &Addressed, table_location: &str) -> Result<()> {
    for location in &addressed.locations {
        let contained = if addressed.prefixes {
            crate::location::is_prefix_within(table_location, location)
        } else {
            crate::location::is_within(table_location, location)
        };

        if !contained {
            return Err(AppError::Forbidden(format!(
                "The request addresses '{location}', which is outside table location \
                 '{table_location}'."
            )));
        }
    }
    Ok(())
}

/// Records what was signed, or what was refused.
///
/// # Why the locations are on the record
///
/// A vended credential is prefix-shaped, so its record names a table and that is
/// the whole story. A signature is request-shaped: the fact worth keeping is not
/// that a caller signed *something* for a table but that it signed a
/// `DeleteObjects` naming nine hundred of its data files. For a deployment that
/// chose signing over vending, "what happened to this object" is the question it
/// chose signing to be able to answer.
///
/// Many locations are truncated to the first few plus a count, so the record
/// stays one line. Every one of them is inside the table the record names — the
/// containment check ran first.
///
/// # Errors
///
/// [`AppError::ServiceUnavailable`] when a *minted write* signature could not be
/// recorded and the auditor fails closed. Reads degrade the other way, like a
/// read decision; a refused signature authorized nothing, so there is no
/// unrecorded grant to refuse.
fn record_signature(
    state: &AppState,
    authorized: &guard::Authorized,
    operation: SignedOp,
    addressed: &Addressed,
    allowed: bool,
) -> Result<()> {
    /// Locations named individually before the record falls back to a count.
    const NAMED: usize = 8;

    let verb = match operation {
        SignedOp::Read => "read",
        SignedOp::Write => "write",
    };

    let locations = if addressed.locations.len() > NAMED {
        format!(
            "{} (and {} more)",
            addressed.locations[..NAMED].join(" "),
            addressed.locations.len() - NAMED
        )
    } else {
        addressed.locations.join(" ")
    };

    let event = crate::auth::AuditEvent::request_sign(verb, &authorized.resource_path(), allowed)
        .with_principal(authorized.principal())
        .with_tenant_id(authorized.principal().tenant_id())
        .with_optional_client_ip(authorized.request().source_ip)
        .with_optional_request_id(authorized.request().request_id.as_deref())
        .with_optional_client_request_id(authorized.request().client_request_id.as_deref())
        .with_detail("locations", locations)
        .with_detail("location_count", addressed.locations.len().to_string());

    if operation == SignedOp::Write && allowed {
        state.auditor.record(&event).map_err(|_| {
            AppError::ServiceUnavailable(
                "The audit trail is unavailable, so no signature was issued.".to_string(),
            )
        })
    } else {
        state.auditor.record_lossy(&event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SigningEndpointConfig {
        SigningEndpointConfig {
            enabled: true,
            endpoint: None,
            region: DEFAULT_REGION.to_string(),
            presign_ttl: std::time::Duration::from_secs(900),
        }
    }

    /// The URL a plan hands back must be one this server would itself recognise.
    /// AWS has no custom endpoint, so the bucket goes in the host.
    #[test]
    fn an_aws_object_url_is_virtual_hosted() {
        assert_eq!(
            object_url("s3://wh/db/t/data/f.parquet", "eu-west-1", &config()).as_deref(),
            Some("https://wh.s3.eu-west-1.amazonaws.com/db/t/data/f.parquet")
        );
    }

    /// A custom endpoint — MinIO and most S3-compatible stores — is path style
    /// unless the deployment says otherwise, because a bucket in the host needs
    /// DNS that a self-hosted store usually does not have.
    #[test]
    fn a_custom_endpoint_is_path_style_by_default() {
        let mut config = config();
        config.endpoint = Some(StorageEndpoint::parse("minio.internal:9000", false).unwrap());
        assert_eq!(
            object_url("s3://wh/db/t/f.parquet", "us-east-1", &config).as_deref(),
            Some("https://minio.internal:9000/wh/db/t/f.parquet")
        );

        config.endpoint = Some(StorageEndpoint::parse("minio.internal:9000", true).unwrap());
        assert_eq!(
            object_url("s3://wh/db/t/f.parquet", "us-east-1", &config).as_deref(),
            Some("https://wh.minio.internal:9000/db/t/f.parquet")
        );
    }

    /// An endpoint without TLS — MinIO or RustFS on a compose network — is
    /// fetched over plain HTTP. A URL that always said `https` would be one the
    /// caller cannot open, which made a restricted plan unreadable there.
    #[test]
    fn a_plain_http_endpoint_is_fetched_over_http() {
        let mut config = config();
        config.endpoint = Some(StorageEndpoint::parse("http://minio:9000/", false).unwrap());
        assert_eq!(
            object_url("s3://wh/db/t/f.parquet", "us-east-1", &config).as_deref(),
            Some("http://minio:9000/wh/db/t/f.parquet")
        );
    }

    /// The store this server reads is the store it signs for, so naming it once
    /// is enough — and a client that reaches it by another name can be told so.
    #[test]
    fn signing_defaults_to_the_store_this_server_reads() {
        let storage = std::collections::HashMap::from([
            ("s3.endpoint".to_string(), "http://s3:9000".to_string()),
            ("s3.path-style-access".to_string(), "false".to_string()),
            ("s3.region".to_string(), "eu-central-1".to_string()),
        ]);
        let mut section = crate::config::server_config::SigningConfig::default();
        let read = |section: &_, aws| SigningEndpointConfig::new(section, &storage, aws).unwrap();

        let inherited = read(&section, Some("us-west-2"));
        assert_eq!(
            inherited.endpoint,
            Some(StorageEndpoint::parse("http://s3:9000", true).unwrap())
        );
        assert_eq!(inherited.region, "eu-central-1");

        section.endpoint = Some("https://s3.example.com".to_string());
        section.path_style = Some(true);
        section.region = Some("eu-west-1".to_string());
        let own = read(&section, None);
        assert_eq!(
            own.endpoint,
            Some(StorageEndpoint::parse("https://s3.example.com", false).unwrap())
        );
        assert_eq!(own.region, "eu-west-1");

        section.endpoint = Some("https://s3.example.com/minio".to_string());
        assert!(SigningEndpointConfig::new(&section, &storage, None).is_err());
    }

    /// China is a partition with its own domain; the global name has no bucket
    /// there.
    #[test]
    fn a_chinese_region_has_its_own_domain() {
        let url = object_url("s3://wh/db/t/f.parquet", "cn-north-1", &config()).unwrap();
        assert_eq!(
            url,
            "https://wh.s3.cn-north-1.amazonaws.com.cn/db/t/f.parquet"
        );
        let parsed = split_bucket_and_key(&reqwest::Url::parse(&url).unwrap(), &config()).unwrap();
        assert_eq!(parsed, ("wh".to_string(), "db/t/f.parquet".to_string()));
    }

    /// Each key segment is encoded on its own, so a space or a `#` cannot end the
    /// path early while `/` still separates keys. A name may be any Unicode
    /// outside general category `C`, so this is not a hypothetical.
    #[test]
    fn a_key_is_encoded_per_segment() {
        let url = object_url("s3://wh/db/my table/a#b.parquet", "us-east-1", &config())
            .expect("an s3 location");
        assert!(url.ends_with("/db/my%20table/a%23b.parquet"), "{url}");
        assert_eq!(url.matches('/').count(), 5, "separators survive: {url}");
    }

    /// Only S3 has a pre-signed form here. Anything else returns `None` and the
    /// caller refuses rather than inventing a URL.
    #[test]
    fn a_non_s3_location_has_no_presigned_form() {
        for location in [
            "gs://wh/db/t/f.parquet",
            "abfss://c@a.dfs.core.windows.net/t/f.parquet",
            "file:///var/lib/wh/t/f.parquet",
            "s3://wh",
            "s3://wh/",
        ] {
            assert!(
                object_url(location, "us-east-1", &config()).is_none(),
                "{location} must have no pre-signed form"
            );
        }
    }

    fn request(uri: &str) -> RemoteSignRequest {
        RemoteSignRequest {
            region: "eu-west-1".to_string(),
            uri: uri.to_string(),
            method: "GET".to_string(),
            headers: HeaderMultiMap::new(),
            properties: BTreeMap::new(),
            body: None,
            provider: None,
        }
    }

    fn url(uri: &str) -> reqwest::Url {
        reqwest::Url::parse(uri).unwrap()
    }

    // ── URL styles ──────────────────────────────────────────────────────

    fn aws(host: &str) -> Option<BucketIn> {
        aws_bucket_in(&url(&format!("https://{host}/x")))
    }

    #[test]
    fn aws_virtual_host_urls_yield_the_bucket_from_the_host() {
        for (host, bucket) in [
            ("wh.s3.amazonaws.com", "wh"),
            ("wh.s3.eu-west-1.amazonaws.com", "wh"),
            ("wh.s3-eu-west-1.amazonaws.com", "wh"),
            ("wh.s3.dualstack.eu-west-1.amazonaws.com", "wh"),
            ("wh.s3-fips.us-gov-west-1.amazonaws.com", "wh"),
            ("wh.s3-accelerate.dualstack.amazonaws.com", "wh"),
            ("wh.s3.cn-north-1.amazonaws.com.cn", "wh"),
            // A bucket name may contain dots, and may look like the endpoint.
            (
                "my.dotted.bucket.s3.eu-west-1.amazonaws.com",
                "my.dotted.bucket",
            ),
            (
                "logs.s3.archive.s3.eu-west-1.amazonaws.com",
                "logs.s3.archive",
            ),
        ] {
            assert_eq!(
                aws(host),
                Some(BucketIn::Host(bucket.to_string())),
                "{host}"
            );
        }
    }

    #[test]
    fn aws_path_style_urls_yield_no_host_bucket() {
        for host in [
            "s3.amazonaws.com",
            "s3.eu-west-1.amazonaws.com",
            "s3-eu-west-1.amazonaws.com",
        ] {
            assert_eq!(aws(host), Some(BucketIn::Path), "{host}");
        }
    }

    #[test]
    fn a_host_that_is_not_an_object_endpoint_is_not_read() {
        for host in [
            "minio:9000",
            "amazonaws.com",
            "wh.s3-website-eu-west-1.amazonaws.com",
            "wh.s3-website.eu-central-1.amazonaws.com",
            "ap-123456789012.s3-accesspoint.eu-west-1.amazonaws.com",
            "123456789012.s3-control.eu-west-1.amazonaws.com",
            "wh.s3.example.amazonaws.com",
            "wh.s3.eu-west-1.amazonaws.com.",
            "wh.s3.eu-west-1.amazonaws.com:444",
            "wh.s3.eu-west-1.amazonaws.com.evil.example",
        ] {
            assert_eq!(aws(host), None, "{host}");
        }
    }

    /// An endpoint that serves path style reads the bucket from the path
    /// whatever the host says, so `bucket.endpoint` may only be read as a bucket
    /// where the configuration says the endpoint does.
    #[test]
    fn a_custom_endpoint_reads_the_bucket_from_the_host_only_when_told_to() {
        let path = StorageEndpoint::parse("http://minio:9000", false).unwrap();
        let virtual_host = StorageEndpoint::parse("http://minio:9000", true).unwrap();
        let on_host = || Some(BucketIn::Host("wh".to_string()));
        for (address, with_path, with_virtual_host) in [
            (
                "http://minio:9000/wh/k",
                Some(BucketIn::Path),
                Some(BucketIn::Path),
            ),
            ("http://wh.minio:9000/k", None, on_host()),
            ("http://minio:9001/wh/k", None, None),
            ("http://whminio:9000/k", None, None),
            ("http://.minio:9000/k", None, None),
            ("https://wh.s3.eu-west-1.amazonaws.com/k", None, None),
        ] {
            let Ok(address) = reqwest::Url::parse(address) else {
                continue;
            };
            assert_eq!(path.bucket_in(&address), with_path, "{address}");
            assert_eq!(
                virtual_host.bucket_in(&address),
                with_virtual_host,
                "{address}"
            );
        }
    }

    #[test]
    fn path_style_takes_the_bucket_from_the_first_segment() {
        let (bucket, key) = split_bucket_and_key(
            &url("https://s3.eu-west-1.amazonaws.com/wh/db/t/data/f.parquet"),
            &config(),
        )
        .unwrap();
        assert_eq!(bucket, "wh");
        assert_eq!(key, "db/t/data/f.parquet");
    }

    #[test]
    fn virtual_host_style_takes_the_whole_path_as_the_key() {
        let (bucket, key) = split_bucket_and_key(
            &url("https://wh.s3.eu-west-1.amazonaws.com/db/t/data/f.parquet"),
            &config(),
        )
        .unwrap();
        assert_eq!(bucket, "wh");
        assert_eq!(key, "db/t/data/f.parquet");
    }

    #[test]
    fn a_percent_encoded_key_decodes_to_what_s3_addresses() {
        let (_, key) = split_bucket_and_key(
            &url("https://wh.s3.amazonaws.com/db/t/data/region%3DEU/f%20g.parquet"),
            &config(),
        )
        .unwrap();
        assert_eq!(key, "db/t/data/region=EU/f g.parquet");
    }

    /// `%2F` hides a separator from the URL parser, so the path that would be
    /// checked and the path that gets signed are two different things.
    #[test]
    fn a_segment_that_decodes_into_a_separator_is_refused() {
        let err = split_bucket_and_key(
            &url("https://wh.s3.amazonaws.com/db/t%2F..%2Fother/f.parquet"),
            &config(),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    /// A URL parser resolves dot segments and, under a special scheme, reads a
    /// backslash as a separator. So a URI whose *raw* path leaves the table
    /// reads here as one that does not — and S3, which takes the key literally,
    /// would act on the raw one.
    ///
    /// The answer is not to refuse the spelling but to sign the resolved one:
    /// what was checked is what is signed and what is handed back. The signature
    /// then does not verify against anything else, so the escape stops being
    /// reachable rather than being enumerated.
    #[test]
    fn the_signed_uri_is_the_one_containment_was_checked_against() {
        for raw in [
            "https://wh.s3.amazonaws.com/other/../db/t/data/f.parquet",
            r"https://wh.s3.amazonaws.com/other\..\..\db\t\data\f.parquet",
            "https://wh.s3.amazonaws.com/db/t/data/x/%2E%2E/f.parquet",
        ] {
            let payload = request(raw);
            let (addressed, _) = resolve("GET", &payload, &config())
                .unwrap_or_else(|e| panic!("{raw} should resolve: {e}"));

            assert_eq!(
                addressed.locations,
                vec!["s3://wh/db/t/data/f.parquet"],
                "{raw} resolves inside the table"
            );
            assert!(
                confine(&addressed, "s3://wh/db/t").is_ok(),
                "{raw} passes containment"
            );
            assert_eq!(
                addressed.uri, "https://wh.s3.amazonaws.com/db/t/data/f.parquet",
                "{raw} must be signed as the path that was checked, not as sent"
            );
            assert_ne!(
                addressed.uri, raw,
                "{raw} was signed verbatim, so S3 would act on a key nothing checked"
            );
        }
    }

    /// A fragment never reaches the storage service, so a signature covering one
    /// covers a string the request cannot reproduce.
    #[test]
    fn a_uri_carrying_a_fragment_is_refused() {
        let payload = request("https://wh.s3.amazonaws.com/db/t/data/f.parquet#frag");
        assert_eq!(
            resolve("GET", &payload, &config())
                .unwrap_err()
                .status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    // ── Operations ──────────────────────────────────────────────────────

    #[test]
    fn a_get_reads_one_object() {
        let payload = request("https://wh.s3.amazonaws.com/db/t/data/f.parquet");
        let (addressed, op) = resolve("GET", &payload, &config()).unwrap();
        assert_eq!(op, SignedOp::Read);
        assert_eq!(addressed.locations, vec!["s3://wh/db/t/data/f.parquet"]);
        assert!(!addressed.prefixes);
    }

    #[test]
    fn a_put_writes_one_object() {
        let payload = request("https://wh.s3.amazonaws.com/db/t/data/f.parquet");
        let (_, op) = resolve("PUT", &payload, &config()).unwrap();
        assert_eq!(op, SignedOp::Write);
    }

    /// The string checked and the string signed are one string, and an empty
    /// path segment is where that stopped being true.
    ///
    /// `…amazonaws.com//db/t/x` addresses the key `/db/t/x`. Folding the empty
    /// segment away handed containment the key `db/t/x` — inside the table —
    /// while the signature covered the one outside it, so a caller with
    /// `Update` on its own table could have a signature minted for objects no
    /// table owns, beyond the reach of a purge.
    #[test]
    fn an_empty_path_segment_is_part_of_the_key() {
        let payload = request("https://wh.s3.amazonaws.com//db/t/data/f.parquet");
        let (addressed, _) = resolve("PUT", &payload, &config()).unwrap();

        assert_eq!(
            addressed.locations,
            vec!["s3://wh//db/t/data/f.parquet"],
            "the empty segment survives into the location that gets checked"
        );
        assert!(
            confine(&addressed, "s3://wh/db/t").is_err(),
            "a key outside the table must not be confined to it"
        );
    }

    /// The same hole one level along: an empty segment *inside* the key.
    #[test]
    fn an_interior_empty_segment_is_part_of_the_key() {
        let payload = request("https://wh.s3.amazonaws.com/db/t//data/f.parquet");
        let (addressed, _) = resolve("PUT", &payload, &config()).unwrap();
        assert_eq!(addressed.locations, vec!["s3://wh/db/t//data/f.parquet"]);
        // `db/t//data/…` is a key under `db/t/`, so this one is genuinely
        // inside the table and stays signable.
        assert!(confine(&addressed, "s3://wh/db/t").is_ok());
    }

    /// Path style with a blank bucket position names no bucket, and the key
    /// must not silently absorb what followed it.
    #[test]
    fn a_blank_bucket_position_is_refused() {
        let mut path_style = config();
        path_style.endpoint = Some(StorageEndpoint::parse("minio.internal", false).unwrap());
        let payload = request("https://minio.internal//wh/db/t/f.parquet");
        assert_eq!(
            resolve("GET", &payload, &path_style)
                .unwrap_err()
                .status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn a_multipart_upload_addresses_its_own_key() {
        let payload = request("https://wh.s3.amazonaws.com/db/t/data/f.parquet?uploads");
        let (addressed, op) = resolve("POST", &payload, &config()).unwrap();
        assert_eq!(op, SignedOp::Write);
        assert_eq!(addressed.locations, vec!["s3://wh/db/t/data/f.parquet"]);
    }

    /// The keys are in the body, so reading only the path would authorize the
    /// whole bucket.
    #[test]
    fn delete_objects_is_authorized_against_the_keys_in_its_body() {
        let mut payload = request("https://wh.s3.amazonaws.com/?delete");
        payload.body = Some(
            "<Delete><Object><Key>db/t/data/a.parquet</Key></Object>\
             <Object><Key>db/t/data/b.parquet</Key></Object></Delete>"
                .to_string(),
        );

        let (addressed, op) = resolve("POST", &payload, &config()).unwrap();
        assert_eq!(op, SignedOp::Write);
        assert_eq!(
            addressed.locations,
            vec!["s3://wh/db/t/data/a.parquet", "s3://wh/db/t/data/b.parquet"]
        );
    }

    #[test]
    fn delete_objects_without_a_body_is_refused() {
        let payload = request("https://wh.s3.amazonaws.com/?delete");
        assert!(resolve("POST", &payload, &config()).is_err());
    }

    /// S3 dispatches on the path: a key here would make the signed request an
    /// object delete that ignores the body this authorization read.
    #[test]
    fn delete_objects_naming_an_object_in_the_path_is_refused() {
        let mut payload = request("https://wh.s3.amazonaws.com/db/t/x?delete");
        payload.body = Some("<Delete><Object><Key>db/t/a</Key></Object></Delete>".to_string());
        assert!(resolve("POST", &payload, &config()).is_err());
    }

    #[test]
    fn a_listing_is_authorized_against_its_prefix() {
        let payload = request("https://wh.s3.amazonaws.com/?list-type=2&prefix=db/t/data/");
        let (addressed, op) = resolve("GET", &payload, &config()).unwrap();
        assert_eq!(op, SignedOp::Read);
        assert_eq!(addressed.locations, vec!["s3://wh/db/t/data/"]);
        assert!(addressed.prefixes);
    }

    #[test]
    fn a_listing_without_a_prefix_is_refused() {
        let payload = request("https://wh.s3.amazonaws.com/?list-type=2");
        assert!(resolve("GET", &payload, &config()).is_err());
    }

    /// Every bucket-level sub-resource other than the two that carry a location
    /// — `?versions`, `?uploads` at bucket scope, `?location` — is unresolvable
    /// and therefore refused.
    #[test]
    fn an_unrecognised_bucket_level_request_is_refused() {
        let payload = request("https://wh.s3.amazonaws.com/?versions");
        assert!(resolve("GET", &payload, &config()).is_err());
    }

    #[test]
    fn an_unsignable_method_is_refused() {
        let payload = request("https://wh.s3.amazonaws.com/db/t/f");
        assert!(resolve("OPTIONS", &payload, &config()).is_err());
    }

    #[test]
    fn a_non_http_uri_is_refused() {
        let payload = request("s3://wh/db/t/f");
        assert!(resolve("GET", &payload, &config()).is_err());
    }

    // ── Containment ─────────────────────────────────────────────────────

    #[test]
    fn an_object_inside_the_table_is_allowed() {
        let addressed = Addressed {
            uri: "https://wh.s3.amazonaws.com/db/t/data/f.parquet".to_string(),
            locations: vec!["s3://wh/db/t/data/f.parquet".to_string()],
            prefixes: false,
        };
        assert!(confine(&addressed, "s3://wh/db/t").is_ok());
    }

    #[test]
    fn an_object_in_a_sibling_table_is_refused() {
        let addressed = Addressed {
            uri: "https://wh.s3.amazonaws.com/db/other/data/f.parquet".to_string(),
            locations: vec!["s3://wh/db/other/data/f.parquet".to_string()],
            prefixes: false,
        };
        assert!(confine(&addressed, "s3://wh/db/t").is_err());
    }

    /// One key outside the table refuses the whole batch: a partially signed
    /// delete is not something the client could act on.
    #[test]
    fn one_stray_key_refuses_the_whole_delete() {
        let addressed = Addressed {
            uri: "https://wh.s3.amazonaws.com/?delete".to_string(),
            locations: vec![
                "s3://wh/db/t/data/a".to_string(),
                "s3://wh/db/other/data/b".to_string(),
            ],
            prefixes: false,
        };
        assert!(confine(&addressed, "s3://wh/db/t").is_err());
    }

    /// S3 matches a list prefix as a raw string, so a prefix that stops at the
    /// table location also returns the keys of same-prefixed siblings.
    #[test]
    fn a_list_prefix_must_sit_strictly_inside_the_table() {
        let table = "s3://wh/db/t";
        let prefix = |p: &str| Addressed {
            uri: "https://wh.s3.amazonaws.com/?list-type=2".to_string(),
            locations: vec![p.to_string()],
            prefixes: true,
        };

        assert!(confine(&prefix("s3://wh/db/t/"), table).is_ok());
        assert!(confine(&prefix("s3://wh/db/t/data/"), table).is_ok());
        assert!(
            confine(&prefix("s3://wh/db/t"), table).is_err(),
            "this prefix also matches s3://wh/db/t2/..."
        );
        assert!(confine(&prefix("s3://wh/db/"), table).is_err());
    }

    // ── DeleteObjects bodies ────────────────────────────────────────────

    #[test]
    fn the_ordinary_delete_body_yields_its_keys() {
        let keys = delete_keys(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\n\
               <Object><Key>db/t/a.parquet</Key></Object>\n\
               <Object><Key>db/t/b.parquet</Key><VersionId>v2</VersionId></Object>\n\
               <Quiet>true</Quiet>\n\
             </Delete>",
        )
        .unwrap();

        assert_eq!(keys, vec!["db/t/a.parquet", "db/t/b.parquet"]);
    }

    #[test]
    fn predefined_entities_resolve_in_a_key() {
        let keys =
            delete_keys("<Delete><Object><Key>a&amp;b/c.parquet</Key></Object></Delete>").unwrap();
        assert_eq!(keys, vec!["a&b/c.parquet"]);
    }

    /// Everything this scanner does not fully understand is refused, because a
    /// key it reads differently from S3 is a key nobody authorized.
    #[test]
    fn anything_unusual_is_refused() {
        for body in [
            "",
            "<Delete></Delete>",
            "<Delete><Object></Object></Delete>",
            // Comment, CDATA, doctype, entity declaration.
            "<Delete><!-- x --><Object><Key>a</Key></Object></Delete>",
            "<Delete><Object><Key><![CDATA[a]]></Key></Object></Delete>",
            "<!DOCTYPE Delete><Delete><Object><Key>a</Key></Object></Delete>",
            // Numeric character reference and an unknown entity.
            "<Delete><Object><Key>a&#47;b</Key></Object></Delete>",
            "<Delete><Object><Key>a&xxe;b</Key></Object></Delete>",
            // Attributes where none belong.
            "<Delete><Object><Key foo=\"bar\">a</Key></Object></Delete>",
            // Structure.
            "<Delete><Key>a</Key></Delete>",
            "<Delete><Object><Key>a</Key></Delete></Object>",
            "<Delete><Object><Key>a</Key></Object>",
            "<Other><Object><Key>a</Key></Object></Other>",
            "stray text<Delete><Object><Key>a</Key></Object></Delete>",
            "<Delete><Object><Key>a</Key></Object></Delete><Delete/>",
        ] {
            assert!(
                delete_keys(body).is_err(),
                "should have been refused: {body}"
            );
        }
    }

    /// Linear in the body length, whatever it contains — the property a general
    /// XML parser's attribute and namespace handling is where DoS bugs live.
    #[test]
    fn a_pathological_body_is_refused_rather_than_chewed_on() {
        let attributes = "a=\"1\" ".repeat(20_000);
        assert!(delete_keys(&format!("<Delete><Object {attributes}/></Delete>")).is_err());
    }

    // ── Operations this endpoint refuses to sign ────────────────────────

    fn with_headers(uri: &str, method: &str, headers: &[(&str, &str)]) -> RemoteSignRequest {
        let mut request = request(uri);
        request.method = method.to_string();
        request.headers = headers
            .iter()
            .map(|(name, value)| ((*name).to_string(), vec![(*value).to_string()]))
            .collect();
        request
    }

    /// The exfiltration primitive this endpoint would otherwise be. The
    /// destination is squarely inside the caller's own table; the source is
    /// somebody else's bucket, fetched with *this server's* storage role.
    #[test]
    fn a_copy_source_is_resolved_and_confined_like_the_destination() {
        let payload = with_headers(
            "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/stolen.parquet",
            "PUT",
            &[("x-amz-copy-source", "/other-bucket/secrets/private.parquet")],
        );

        let (addressed, op) = resolve("PUT", &payload, &config()).unwrap();
        assert_eq!(op, SignedOp::Write);
        assert!(
            addressed
                .locations
                .contains(&"s3://other-bucket/secrets/private.parquet".to_string()),
            "the copy source must be one of the locations confinement sees"
        );
        assert!(
            confine(&addressed, "s3://wh/db/t").is_err(),
            "a source outside the table must be refused"
        );
    }

    #[test]
    fn a_copy_within_the_table_is_still_signed() {
        let payload = with_headers(
            "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/b.parquet",
            "PUT",
            &[("x-amz-copy-source", "wh/db/t/data/a.parquet")],
        );
        let (addressed, _) = resolve("PUT", &payload, &config()).unwrap();
        assert!(confine(&addressed, "s3://wh/db/t").is_ok());
    }

    #[test]
    fn a_copy_source_this_cannot_read_exactly_is_refused() {
        for value in ["", "/", "just-a-bucket", "/bucket/a%ZZb"] {
            let payload = with_headers(
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/x.parquet",
                "PUT",
                &[("x-amz-copy-source", value)],
            );
            assert!(
                resolve("PUT", &payload, &config()).is_err(),
                "should have been refused: {value:?}"
            );
        }
    }

    #[test]
    fn a_copy_source_on_something_that_is_not_a_put_is_refused() {
        let payload = with_headers(
            "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/x.parquet",
            "GET",
            &[("x-amz-copy-source", "/wh/db/t/data/a.parquet")],
        );
        assert!(resolve("GET", &payload, &config()).is_err());
    }

    /// `?acl` is inside the table location and passes every containment check
    /// there is. It also publishes the object to the internet.
    #[test]
    fn a_subresource_that_changes_who_may_read_is_refused() {
        for subresource in ["acl", "tagging", "retention", "legal-hold", "policy"] {
            let uri =
                format!("https://wh.s3.eu-west-1.amazonaws.com/db/t/data/x.parquet?{subresource}");
            let mut payload = request(&uri);
            payload.method = "PUT".to_string();
            assert!(
                resolve("PUT", &payload, &config()).is_err(),
                "should have been refused: ?{subresource}"
            );
        }
    }

    #[test]
    fn the_operations_engines_actually_use_are_still_signed() {
        for (method, uri) in [
            (
                "GET",
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/d/x.parquet",
            ),
            (
                "POST",
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/d/x.parquet?uploads",
            ),
            (
                "PUT",
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/d/x.parquet?partNumber=1&uploadId=u",
            ),
            (
                "GET",
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/d/x.parquet?versionId=v&x-id=GetObject",
            ),
        ] {
            let mut payload = request(uri);
            payload.method = method.to_string();
            let (addressed, _) = resolve(method, &payload, &config())
                .unwrap_or_else(|e| panic!("{method} {uri} should be signable: {e}"));
            assert!(confine(&addressed, "s3://wh/db/t").is_ok());
        }
    }

    #[test]
    fn a_header_that_grants_access_to_somebody_else_is_refused() {
        for header in ["x-amz-acl", "X-Amz-Grant-Read", "x-amz-grant-full-control"] {
            let payload = with_headers(
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/x.parquet",
                "PUT",
                &[(header, "public-read")],
            );
            assert!(
                resolve("PUT", &payload, &config()).is_err(),
                "should have been refused: {header}"
            );
        }
    }

    /// S3 keeps an empty segment, so the source it reads is the one checked:
    /// `/wh//db/t/x` is an object outside `s3://wh/db/t`, and a source with no
    /// bucket names nothing that can be confined.
    #[test]
    fn a_copy_source_is_checked_as_s3_reads_it() {
        let copy = |source: &str| {
            let payload = with_headers(
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/x.parquet",
                "PUT",
                &[("x-amz-copy-source", source)],
            );
            resolve("PUT", &payload, &config())
        };

        for source in ["/wh//db/t/data/a.parquet", "wh//db/t/data/a.parquet"] {
            let (addressed, _) = copy(source).expect("names an object");
            assert_eq!(addressed.locations[1], "s3://wh//db/t/data/a.parquet");
            assert!(confine(&addressed, "s3://wh/db/t").is_err(), "{source}");
        }
        for source in ["//wh/db/t/data/a.parquet", "/wh/", "wh/"] {
            assert!(copy(source).is_err(), "{source} names no bucket and key");
        }
    }

    /// `%+f` is not an escape S3 decodes, so it is not one here either.
    #[test]
    fn an_escape_with_a_sign_is_malformed() {
        assert!(percent_decode("a%+fb").is_err());
        assert!(percent_decode("a%2").is_err());
        assert_eq!(percent_decode("a%2Bb").unwrap(), "a+b");
    }

    /// Retention set through a header outlives every policy change here, exactly
    /// like the `?retention` sub-resource that is refused.
    #[test]
    fn a_header_that_locks_the_object_is_refused() {
        for header in [
            "x-amz-object-lock-mode",
            "X-Amz-Object-Lock-Retain-Until-Date",
            "x-amz-object-lock-legal-hold",
            "x-amz-bypass-governance-retention",
        ] {
            let payload = with_headers(
                "https://wh.s3.eu-west-1.amazonaws.com/db/t/data/x.parquet",
                "PUT",
                &[(header, "COMPLIANCE")],
            );
            assert!(
                resolve("PUT", &payload, &config()).is_err(),
                "should have been refused: {header}"
            );
        }
    }

    /// Every spelling containment and vending accept has a pre-signed form.
    #[test]
    fn hadoop_scheme_aliases_have_a_presigned_form() {
        for scheme in ["s3", "s3a", "s3n"] {
            assert_eq!(
                object_url(
                    &format!("{scheme}://wh/db/t/f.parquet"),
                    "eu-west-1",
                    &config()
                )
                .as_deref(),
                Some("https://wh.s3.eu-west-1.amazonaws.com/db/t/f.parquet"),
                "{scheme}"
            );
        }
        assert!(object_url("s3:///db/t/f.parquet", "eu-west-1", &config()).is_none());
    }
}

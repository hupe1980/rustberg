//! `Idempotency-Key` support, so a retried mutation executes once.
//!
//! Every mutating handler authorizes, then hands its work to
//! [`Idempotency::run`], with or without a key. Authorizing first is the
//! correctness argument: a receipt answers without touching the catalog, so
//! consulting it earlier would keep serving a request after the grant behind it
//! was revoked.
//!
//! # One key, one request
//!
//! The key is client-chosen, so it is scoped to a principal: without that,
//! anyone could send another caller's key and be handed their response. Within
//! that scope it names a single request. The operation, the resource and the body
//! are hashed beside it, and the same key with a different hash is a `422` —
//! answering it from the receipt would report work that was never done.
//!
//! # What is kept
//!
//! A success, and a refusal the same request would meet again (a `4xx`, `409`
//! included). Not a `5xx`, nor an answer about the caller or the moment rather
//! than the request (`401`, `403`, `408`, `429`): after those the key is free.
//!
//! A receipt holds what the operation *did*, not the response: a handler renders
//! that per request. So nothing that depends on the caller's present rights, a
//! storage credential above all, is ever stored or replayed.
//!
//! # An attempt outlives its request
//!
//! The work runs in its own task. A client that disconnects, or a request that
//! times out, stops *waiting* and nothing more: the operation is not cut off
//! half-way, and the receipt is there for the retry. A retry that arrives while
//! the first attempt still runs waits for its answer.
//!
//! # Replicas share the store
//!
//! Behind a load balancer a retry lands on a different replica. A deployment that
//! can have replicas at all (Postgres; redb takes an exclusive file lock) keeps
//! its receipts in a [`SharedIdempotencyStore`]. An attempt claims the key there
//! before it starts, and holds it on a lease so that a replica that dies does not
//! hold it forever.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Json as AxumJson, Response};
use moka::sync::Cache;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use super::extract::Json;
use crate::app::AppState;
use crate::auth::Principal;
use crate::error::{AppError, ErrorModel, IcebergErrorResponse, Result};

/// Header name for idempotency keys.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Response header marking a response that was **replayed** rather than executed.
pub const IDEMPOTENCY_KEY_USED_HEADER: &str = "idempotency-key-used";

/// Default TTL for idempotency keys (24 hours).
pub const DEFAULT_TTL: Duration = Duration::from_secs(86400);

/// Maximum length for idempotency keys.
const MAX_KEY_LENGTH: usize = 256;

/// Joins principal, tenant and key. None of them can contain it, so no two
/// scopes render to the same string.
const SCOPE_SEPARATOR: &str = "\u{1F}";

/// Most bytes of receipts the in-process cache holds.
///
/// Bytes and not entries: the key is client-chosen, and the receipt of a commit
/// holds the table's whole metadata. Beyond it the receipts used longest ago go,
/// which costs their keys what not sending one would have.
const MAX_CACHE_BYTES: u64 = 128 * 1024 * 1024;

/// What an entry occupies beside its key and its receipt.
const ENTRY_BYTES: usize = 256;

/// How long a replica holds a key for an attempt it has not finished.
///
/// Only a replica that died lets it run out, and until then a retry elsewhere is
/// told to come back. Well past any request's own timeout.
const LEASE: Duration = Duration::from_secs(120);

/// How long a retry waits for another replica's attempt, and how often it looks.
const REMOTE_WAIT: Duration = Duration::from_secs(20);
const REMOTE_POLL: Duration = Duration::from_millis(100);

// ============================================================================
// The key a request carries
// ============================================================================

/// The `Idempotency-Key` of a request, with a digest of its body.
///
/// As an extractor on its own it is for a request without a body; [`Keyed`]
/// extracts it together with one.
#[derive(Debug)]
pub struct Idempotency(Option<(String, [u8; 32])>);

impl Idempotency {
    /// A key that keeps no receipt: the work still runs to its end.
    pub fn none() -> Self {
        Self(None)
    }

    /// Whether the request carried a usable key.
    pub fn is_keyed(&self) -> bool {
        self.0.is_some()
    }

    /// Runs `work` once for this key and returns what it did, now or on an
    /// earlier attempt.
    ///
    /// `resource` is whatever the request names outside its body. Call only
    /// after authorizing.
    ///
    /// # Errors
    ///
    /// Whatever `work` returns; [`AppError::UnprocessableEntity`] for a key that
    /// already names a different request; [`AppError::ServiceUnavailable`] when
    /// the shared store cannot be asked, or another replica is still at work.
    pub async fn run<T, F>(
        self,
        state: &AppState,
        principal: &Principal,
        operation: &'static str,
        resource: &impl Serialize,
        work: F,
    ) -> Result<Outcome<T>>
    where
        T: Serialize + DeserializeOwned + Send + 'static,
        F: Future<Output = Result<T>> + Send + 'static,
    {
        let Some((key, body)) = self.0 else {
            let value = state.idempotency_cache.detached(work).await?;
            return Ok(Outcome::Done {
                value,
                replayed: false,
            });
        };

        let mut hasher = Sha256::new();
        hasher.update(
            serde_json::to_vec(&(operation, resource))
                .map_err(|e| AppError::Internal(format!("Unhashable resource: {e}")))?,
        );
        hasher.update(body);

        let scoped = [principal.id(), principal.tenant_id(), &key].join(SCOPE_SEPARATOR);
        state
            .idempotency_cache
            .run(scoped, hasher.finalize().into(), work)
            .await
    }
}

/// The header's value, if it is a usable key.
///
/// One that is empty, too long, or outside ASCII letters, digits, `-` and `_` is
/// treated as absent. The alphabet covers UUIDs and excludes the separator.
fn header_key(headers: &HeaderMap) -> Option<String> {
    let key = headers.get(IDEMPOTENCY_KEY_HEADER)?.to_str().ok()?;
    let usable = (1..=MAX_KEY_LENGTH).contains(&key.len())
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    usable.then(|| key.to_string())
}

impl<S: Send + Sync> FromRequestParts<S> for Idempotency {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        Ok(Self(header_key(&parts.headers).map(|key| (key, [0; 32]))))
    }
}

/// A mutation's JSON body, and the key the request carried.
pub struct Keyed<T>(pub T, pub Idempotency);

impl<T, S> FromRequest<S> for Keyed<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self> {
        let Some(key) = header_key(req.headers()) else {
            let Json(payload) = Json::from_request(req, state).await?;
            return Ok(Self(payload, Idempotency::none()));
        };

        // Read once as a tree, for the digest, and once as the type it is.
        let (parts, body) = req.into_parts();
        let bytes = Bytes::from_request(Request::from_parts(parts.clone(), body), state)
            .await
            .map_err(|rejection| match rejection.status() {
                StatusCode::PAYLOAD_TOO_LARGE => AppError::PayloadTooLarge(rejection.body_text()),
                _ => AppError::BadRequest(rejection.body_text()),
            })?;
        let request = Request::from_parts(parts, Body::from(bytes.clone()));
        let Json(payload) = Json::from_request(request, state).await?;

        let tree = serde_json::from_slice(&bytes)
            .map_err(|e| AppError::BadRequest(format!("Invalid JSON body: {e}")))?;
        let mut hasher = Sha256::new();
        hash_json(&tree, &mut hasher);
        Ok(Self(
            payload,
            Idempotency(Some((key, hasher.finalize().into()))),
        ))
    }
}

/// Hashes a JSON value by what it says: a client that builds its body again may
/// order an object's keys differently, and that is the same request.
fn hash_json(value: &serde_json::Value, hasher: &mut Sha256) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(key, _)| *key);
            hasher.update(b"{");
            for (key, value) in entries {
                hasher.update(Value::from(key.as_str()).to_string());
                hash_json(value, hasher);
            }
            hasher.update(b"}");
        }
        Value::Array(items) => {
            hasher.update(b"[");
            for item in items {
                hash_json(item, hasher);
            }
            hasher.update(b"]");
        }
        scalar => {
            hasher.update(scalar.to_string());
            hasher.update(b",");
        }
    }
}

// ============================================================================
// What came of it
// ============================================================================

/// What a mutation came to, on this attempt or an earlier one.
#[derive(Debug)]
pub enum Outcome<T> {
    /// It took effect.
    Done {
        /// What the operation did.
        value: T,
        /// Whether an earlier attempt did it. See [`mark_replayed`].
        replayed: bool,
    },
    /// An earlier attempt was refused, and this is that refusal.
    Refused(Response),
}

impl<T: Serialize> Outcome<T> {
    /// A `200` whose body is the value.
    pub fn into_json(self) -> Response {
        self.respond(|value| AxumJson(value).into_response())
    }
}

impl Outcome<()> {
    /// A `204`.
    pub fn into_no_content(self) -> Response {
        self.respond(|()| StatusCode::NO_CONTENT.into_response())
    }
}

impl<T> Outcome<T> {
    fn respond(self, render: impl FnOnce(T) -> Response) -> Response {
        match self {
            Self::Done { value, replayed } => {
                let mut response = render(value);
                if replayed {
                    mark_replayed(&mut response);
                }
                response
            }
            Self::Refused(response) => response,
        }
    }
}

/// Says on `response` that it was replayed, so a client can tell a successful
/// retry from a first attempt.
pub fn mark_replayed(response: &mut Response) {
    response.headers_mut().insert(
        IDEMPOTENCY_KEY_USED_HEADER,
        HeaderValue::from_static("true"),
    );
}

/// The record of a finished attempt: `200` with what it did, or the refusal.
#[derive(Debug, Clone)]
pub struct Receipt {
    /// `200`, or the status of the refusal.
    pub status: StatusCode,
    /// The operation's value, or the error body, as JSON.
    pub body: Bytes,
}

impl Receipt {
    /// The receipt for `result`, or `None` when the next attempt may differ.
    fn of<T: Serialize>(result: &Result<T>) -> Option<Self> {
        let (status, body) = match result {
            Ok(value) => (StatusCode::OK, serde_json::to_vec(value)),
            Err(error) => {
                let status = error.status_code();
                let about_the_moment = matches!(
                    status,
                    StatusCode::UNAUTHORIZED
                        | StatusCode::FORBIDDEN
                        | StatusCode::REQUEST_TIMEOUT
                        | StatusCode::TOO_MANY_REQUESTS
                );
                if !status.is_client_error() || about_the_moment {
                    return None;
                }
                let body = IcebergErrorResponse {
                    error: ErrorModel {
                        message: error.to_string(),
                        error_type: error.error_type().to_string(),
                        code: status.as_u16(),
                        stack: Vec::new(),
                    },
                };
                (status, serde_json::to_vec(&body))
            }
        };
        match body {
            Ok(body) => Some(Self {
                status,
                body: body.into(),
            }),
            Err(e) => {
                tracing::error!(error = %e, "An operation's result could not be recorded");
                None
            }
        }
    }

    fn replay<T: DeserializeOwned>(&self) -> Result<Outcome<T>> {
        if self.status.is_success() {
            let value = serde_json::from_slice(&self.body)
                .map_err(|e| AppError::Internal(format!("Unreadable idempotency receipt: {e}")))?;
            return Ok(Outcome::Done {
                value,
                replayed: true,
            });
        }
        let headers = [(header::CONTENT_TYPE, "application/json")];
        let mut response = (self.status, headers, self.body.clone()).into_response();
        mark_replayed(&mut response);
        Ok(Outcome::Refused(response))
    }
}

// ============================================================================
// Shared store
// ============================================================================

/// What a [`SharedIdempotencyStore`] says to an attempt that wants a key.
#[derive(Debug)]
pub enum Claim {
    /// The key is this attempt's. The number identifies the lease.
    Held(i64),
    /// An earlier attempt finished.
    Settled(Receipt),
    /// The key already names a different request.
    Mismatch,
    /// Another attempt holds the key.
    Running,
}

/// Where replicas keep receipts they all can read.
///
/// Implemented by the Postgres catalog, which is the only backend a multi-replica
/// deployment can use.
#[async_trait::async_trait]
pub trait SharedIdempotencyStore: Send + Sync + std::fmt::Debug {
    /// Claims `key` for `lease`, atomically: of several callers one is told
    /// [`Claim::Held`]. An expired claim or receipt counts as absent.
    ///
    /// # Errors
    ///
    /// Whatever the backing store reported.
    async fn claim(
        &self,
        key: &str,
        fingerprint: &[u8; 32],
        lease: Duration,
    ) -> Result<Claim, String>;

    /// Ends a lease: with a receipt to keep for `ttl`, or by freeing the key.
    /// Does nothing if the lease ran out and the key went to someone else.
    ///
    /// # Errors
    ///
    /// Whatever the backing store reported.
    async fn finish(
        &self,
        key: &str,
        lease: i64,
        receipt: Option<&Receipt>,
        ttl: Duration,
    ) -> Result<(), String>;
}

// ============================================================================
// Idempotency Cache
// ============================================================================

/// Attempts running in this process, and their receipts — unless a shared store
/// keeps those.
#[derive(Clone)]
pub struct IdempotencyCache {
    slots: Cache<String, Arc<Slot>>,
    shared: Option<Arc<dyn SharedIdempotencyStore>>,
    ttl: Duration,
    /// Mutations in progress, keyed or not, whose clients may have gone.
    running: TaskTracker,
}

/// One key: the request it names, and how far that has got.
struct Slot {
    fingerprint: [u8; 32],
    progress: watch::Sender<Progress>,
}

enum Progress {
    Running,
    Settled(Receipt),
    /// Ended with nothing to replay; the key is free.
    Released,
}

impl Slot {
    /// What this entry occupies, by its receipt as it stands.
    fn weight(&self, key: &str) -> u32 {
        let receipt = match &*self.progress.borrow() {
            Progress::Settled(receipt) => receipt.body.len(),
            Progress::Running | Progress::Released => 0,
        };
        u32::try_from(ENTRY_BYTES + key.len() + receipt).unwrap_or(u32::MAX)
    }

    /// Waits for the attempt to end. `None` when it left no receipt.
    async fn receipt(&self) -> Option<Receipt> {
        let mut progress = self.progress.subscribe();
        match &*progress
            .wait_for(|p| !matches!(p, Progress::Running))
            .await
            .ok()?
        {
            Progress::Settled(receipt) => Some(receipt.clone()),
            Progress::Running | Progress::Released => None,
        }
    }
}

impl std::fmt::Debug for IdempotencyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyCache")
            .field("ttl", &self.ttl)
            .field("shared", &self.shared.is_some())
            .finish()
    }
}

impl IdempotencyCache {
    /// An in-process cache with the given TTL.
    pub fn new(ttl: Duration) -> Self {
        Self::bounded(ttl, MAX_CACHE_BYTES)
    }

    fn bounded(ttl: Duration, bytes: u64) -> Self {
        Self {
            slots: Cache::builder()
                .max_capacity(bytes)
                .weigher(|key: &String, slot: &Arc<Slot>| slot.weight(key))
                // The newest key is the one a retry will name, so it is never
                // the one refused.
                .eviction_policy(moka::policy::EvictionPolicy::lru())
                .time_to_live(ttl)
                .build(),
            shared: None,
            ttl,
            running: TaskTracker::new(),
        }
    }

    /// The same, with receipts in a store every replica reads.
    pub fn with_shared_store(mut self, store: Arc<dyn SharedIdempotencyStore>) -> Self {
        self.shared = Some(store);
        self
    }

    /// Waits for mutations in progress, for up to `limit`; whether all ended.
    pub(crate) async fn settled(&self, limit: Duration) -> bool {
        self.running.close();
        tokio::time::timeout(limit, self.running.wait())
            .await
            .is_ok()
    }

    /// Runs `work` to its end, whether or not the caller stays to hear it.
    async fn detached<T: Send + 'static>(
        &self,
        work: impl Future<Output = Result<T>> + Send + 'static,
    ) -> Result<T> {
        self.running
            .spawn(work.in_current_span())
            .await
            .map_err(|e| AppError::Internal(format!("The operation did not finish: {e}")))?
    }

    /// The configured TTL, which `/v1/config` advertises.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    async fn run<T, F>(&self, key: String, fingerprint: [u8; 32], work: F) -> Result<Outcome<T>>
    where
        T: Serialize + DeserializeOwned + Send + 'static,
        F: Future<Output = Result<T>> + Send + 'static,
    {
        let slot = loop {
            let entry = self.slots.entry_by_ref(&key).or_insert_with(|| {
                Arc::new(Slot {
                    fingerprint,
                    progress: watch::Sender::new(Progress::Running),
                })
            });
            if entry.is_fresh() {
                break entry.into_value();
            }
            let slot = entry.into_value();
            if slot.fingerprint != fingerprint {
                return Err(reused());
            }
            if let Some(receipt) = slot.receipt().await {
                return receipt.replay();
            }
        };

        let attempt = Attempt {
            cache: self.clone(),
            key,
            slot,
        };
        self.detached(attempt.run(work)).await
    }
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self::new(DEFAULT_TTL)
    }
}

/// A running attempt. Dropped without settling — a panic, a shutdown — it frees
/// the key, so nobody waits for an answer that is not coming.
struct Attempt {
    cache: IdempotencyCache,
    key: String,
    slot: Arc<Slot>,
}

impl Attempt {
    async fn run<T, F>(self, work: F) -> Result<Outcome<T>>
    where
        T: Serialize + DeserializeOwned,
        F: Future<Output = Result<T>>,
    {
        let Some(shared) = self.cache.shared.clone() else {
            let result = work.await;
            if let Some(receipt) = Receipt::of(&result) {
                self.slot.progress.send_replace(Progress::Settled(receipt));
                // Weighed when it is inserted, and only now does it have a size.
                let slot = self.slot.clone();
                self.cache.slots.insert(self.key.clone(), slot);
            }
            return done(result);
        };

        let lease = match claim(&*shared, &self.key, &self.slot.fingerprint).await? {
            Claim::Held(lease) => lease,
            Claim::Settled(receipt) => return receipt.replay(),
            Claim::Mismatch => return Err(reused()),
            Claim::Running => {
                return Err(AppError::ServiceUnavailable(
                    "Another replica is still working on this Idempotency-Key".to_string(),
                ));
            }
        };
        let result = work.await;
        let receipt = Receipt::of(&result);
        if let Err(e) = shared
            .finish(&self.key, lease, receipt.as_ref(), self.cache.ttl)
            .await
        {
            // The operation stands, so its caller is told so. A retry waits for
            // the lease to run out and then executes.
            tracing::error!(error = %e, "Failed to record an idempotency receipt");
        }
        if let Some(receipt) = receipt {
            self.slot.progress.send_replace(Progress::Settled(receipt));
        }
        done(result)
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        // With a shared store the slot only joins attempts in this process: one
        // place says what a key came to, and when it expires.
        let settled = matches!(*self.slot.progress.borrow(), Progress::Settled(_));
        if !settled || self.cache.shared.is_some() {
            self.cache.slots.invalidate(&self.key);
        }
        if !settled {
            self.slot.progress.send_replace(Progress::Released);
        }
    }
}

fn done<T>(result: Result<T>) -> Result<Outcome<T>> {
    result.map(|value| Outcome::Done {
        value,
        replayed: false,
    })
}

fn reused() -> AppError {
    AppError::UnprocessableEntity(
        "This Idempotency-Key was already used for a different request. Use a new key for \
         each operation, and the same one only to retry it."
            .to_string(),
    )
}

/// Claims `key`, waiting a while for another replica that holds it.
///
/// A store that cannot be asked refuses the request: it is the database the
/// catalog itself lives in, and running anyway would drop the guarantee the
/// client sent the key for.
async fn claim(
    shared: &dyn SharedIdempotencyStore,
    key: &str,
    fingerprint: &[u8; 32],
) -> Result<Claim> {
    let deadline = Instant::now() + REMOTE_WAIT;
    loop {
        match shared.claim(key, fingerprint, LEASE).await {
            Ok(Claim::Running) if Instant::now() < deadline => {
                tokio::time::sleep(REMOTE_POLL).await;
            }
            Ok(claim) => return Ok(claim),
            Err(e) => {
                return Err(AppError::ServiceUnavailable(format!(
                    "The idempotency store did not answer: {e}"
                )));
            }
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const REQUEST: [u8; 32] = [1; 32];

    fn cache() -> IdempotencyCache {
        IdempotencyCache::new(Duration::from_secs(60))
    }

    /// Runs `result` under key `k`; returns whether it was replayed.
    async fn attempt(cache: &IdempotencyCache, result: Result<u32>) -> Result<bool> {
        match cache
            .run("k".to_string(), REQUEST, async move { result })
            .await?
        {
            Outcome::Done { replayed, .. } => Ok(replayed),
            Outcome::Refused(response) => {
                assert!(response.status().is_client_error());
                Ok(true)
            }
        }
    }

    #[test]
    fn a_key_is_ascii_letters_digits_dashes_and_underscores() {
        let key = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(IDEMPOTENCY_KEY_HEADER, value.parse().unwrap());
            header_key(&headers)
        };
        assert!(key("01895c3e-8844-7fff-a5cb-7a583a3e51fe").is_some());
        assert!(key(&"a".repeat(MAX_KEY_LENGTH)).is_some());
        assert!(key("with_underscore").is_some());
        for bad in ["", "with space", "at@sign", &"a".repeat(MAX_KEY_LENGTH + 1)] {
            assert!(key(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_body_is_hashed_by_what_it_says() {
        let hash = |text: &str| {
            let mut hasher = Sha256::new();
            hash_json(&serde_json::from_str(text).unwrap(), &mut hasher);
            hasher.finalize()
        };
        assert_eq!(
            hash(r#"{"a": 1, "b": {"c": [], "d": null}}"#),
            hash(r#"{"b":{"d":null,"c":[]},"a":1}"#)
        );
        for (one, other) in [
            ("[1, 2]", "[2, 1]"),
            ("[1, 2]", "[12]"),
            ("[[1], 2]", "[[1, 2]]"),
            (r#"{"a": "1"}"#, r#"{"a": 1}"#),
            (r#"{"a": {}, "b": 1}"#, r#"{"a": {"b": 1}}"#),
        ] {
            assert_ne!(hash(one), hash(other), "{one} {other}");
        }
    }

    /// The spec's finalization rules: keep a success and a `4xx` the request
    /// would meet again, free the key after anything else.
    #[tokio::test]
    async fn only_an_answer_that_would_repeat_is_kept() {
        let refused = |error: AppError| async move {
            let cache = cache();
            attempt(&cache, Err(error)).await.unwrap_err();
            attempt(&cache, Ok(1)).await.unwrap()
        };
        assert!(refused(AppError::TableAlreadyExists("t".into())).await);
        assert!(refused(AppError::CommitConflict("c".into())).await);
        assert!(refused(AppError::BadRequest("b".into())).await);
        assert!(refused(AppError::NoSuchTable("t".into())).await);

        assert!(!refused(AppError::Internal("i".into())).await);
        assert!(!refused(AppError::ServiceUnavailable("s".into())).await);
        assert!(!refused(AppError::NotSupported("n".into())).await);
        assert!(!refused(AppError::Forbidden("f".into())).await);
        assert!(!refused(AppError::RateLimited).await);

        let cache = cache();
        assert!(!attempt(&cache, Ok(1)).await.unwrap());
        assert!(attempt(&cache, Ok(2)).await.unwrap());
    }

    #[tokio::test]
    async fn a_receipt_expires_with_its_ttl() {
        let cache = IdempotencyCache::new(Duration::from_millis(20));
        assert!(!attempt(&cache, Ok(1)).await.unwrap());
        std::thread::sleep(Duration::from_millis(40));
        assert!(!attempt(&cache, Ok(1)).await.unwrap());
    }

    /// Work that panics leaves the key free and nobody waiting.
    #[tokio::test]
    async fn a_panic_frees_the_key() {
        let cache = cache();
        let work = async { panic!("on purpose") };
        let died: Result<Outcome<u32>> = cache.run("k".to_string(), REQUEST, work).await;
        assert!(matches!(died, Err(AppError::Internal(_))));
        assert!(!attempt(&cache, Ok(1)).await.unwrap());
    }

    /// A commit's receipt holds the table's metadata, so entries are bounded by
    /// what they weigh, and the newest key is the one that keeps its receipt.
    #[tokio::test]
    async fn receipts_are_bounded_by_their_size() {
        let cache = IdempotencyCache::bounded(Duration::from_secs(60), 100_000);
        let body = "x".repeat(10_000);
        for i in 0..50 {
            let body = body.clone();
            cache
                .run(format!("k{i}"), REQUEST, async move { Ok(body) })
                .await
                .unwrap();
        }
        cache.slots.run_pending_tasks();
        assert!(cache.slots.weighted_size() <= 100_000);
        assert!(cache.slots.contains_key("k49"));
        assert!(!cache.slots.contains_key("k0"));
    }

    /// A shared store in memory: fingerprint, and the receipt once there is one.
    #[derive(Debug, Default)]
    struct Memory(Mutex<HashMap<String, Held>>);

    type Held = ([u8; 32], Option<Receipt>);

    #[async_trait::async_trait]
    impl SharedIdempotencyStore for Memory {
        async fn claim(&self, key: &str, fp: &[u8; 32], _: Duration) -> Result<Claim, String> {
            let mut rows = self.0.lock().unwrap();
            Ok(match rows.get(key) {
                None => {
                    rows.insert(key.to_string(), (*fp, None));
                    Claim::Held(0)
                }
                Some((found, _)) if found != fp => Claim::Mismatch,
                Some((_, Some(receipt))) => Claim::Settled(receipt.clone()),
                Some((_, None)) => Claim::Running,
            })
        }
        async fn finish(
            &self,
            key: &str,
            _: i64,
            receipt: Option<&Receipt>,
            _: Duration,
        ) -> Result<(), String> {
            let mut rows = self.0.lock().unwrap();
            match receipt {
                Some(receipt) => rows.get_mut(key).unwrap().1 = Some(receipt.clone()),
                None => drop(rows.remove(key)),
            }
            Ok(())
        }
    }

    /// Two replicas racing on one key run the work once, and the loser waits for
    /// the winner's answer.
    #[tokio::test]
    async fn replicas_racing_on_one_key_run_once() {
        let store = Arc::new(Memory::default());
        let runs = Arc::new(AtomicUsize::new(0));
        let replica = || {
            let cache = cache().with_shared_store(store.clone());
            let runs = runs.clone();
            async move {
                cache
                    .run("k".to_string(), REQUEST, async move {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        Ok(runs.fetch_add(1, Ordering::SeqCst))
                    })
                    .await
            }
        };
        let (a, b) = tokio::join!(replica(), replica());
        for outcome in [a, b] {
            assert!(matches!(outcome, Ok(Outcome::Done { value: 0, .. })));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        let other = cache().with_shared_store(store);
        let reused: Result<Outcome<u32>> =
            other.run("k".to_string(), [2; 32], async { Ok(1) }).await;
        assert!(matches!(reused, Err(AppError::UnprocessableEntity(_))));
    }

    /// A failure frees the key for every replica.
    #[tokio::test]
    async fn a_failure_on_one_replica_can_be_retried_on_another() {
        let store = Arc::new(Memory::default());
        let first = cache().with_shared_store(store.clone());
        attempt(&first, Err(AppError::Internal("down".into())))
            .await
            .unwrap_err();
        let second = cache().with_shared_store(store);
        assert!(!attempt(&second, Ok(1)).await.unwrap());
    }

    /// A store that cannot say whether the key was used refuses the request;
    /// running it anyway could run it twice.
    #[tokio::test]
    async fn a_broken_shared_store_refuses_keyed_work() {
        #[derive(Debug)]
        struct Broken;

        #[async_trait::async_trait]
        impl SharedIdempotencyStore for Broken {
            async fn claim(&self, _: &str, _: &[u8; 32], _: Duration) -> Result<Claim, String> {
                Err("down".to_string())
            }
            async fn finish(
                &self,
                _: &str,
                _: i64,
                _: Option<&Receipt>,
                _: Duration,
            ) -> Result<(), String> {
                Err("down".to_string())
            }
        }

        let cache = cache().with_shared_store(Arc::new(Broken));
        let refused = attempt(&cache, Ok(1)).await;
        assert!(matches!(refused, Err(AppError::ServiceUnavailable(_))));
    }
}

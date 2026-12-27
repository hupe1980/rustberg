//! Application builder and state management.
//!
//! This module provides the main App structure that configures and runs
//! the Iceberg REST Catalog service.

use axum::Router;
use axum::http::{HeaderName, HeaderValue, Method};
use std::sync::Arc;
use std::time::Duration;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::{self, TraceLayer};
use tracing::Level;

use crate::auth::{
    AllowAllAuthenticator, AllowAllAuthorizer, ApiKeyAuthenticator, Authenticator, Authorizer,
    CedarAuthorizer, ChainAuthenticator, InMemoryApiKeyStore, JwtAuthenticator, JwtConfig,
    RateLimitConfig, RateLimiter,
};
use crate::catalog::{self, CatalogStore, IdempotencyCache};
use crate::config;
use crate::config::CorsConfig;
use crate::credentials::{NoopCredentialProvider, StorageCredentialProvider};
use crate::observability::metrics::MetricsRegistry;
use crate::utils::temp_path;

// ============================================================================
// Error shape
// ============================================================================

/// Gives an error produced *below* the handlers the same envelope they use.
///
/// # Why this is a layer and not a fallback
///
/// The Iceberg REST spec defines every error as
/// `{"error": {"message", "type", "code"}}`, and this server's own errors —
/// [`AppError`](crate::error::AppError) — are already that shape. The ones that
/// are not come from *underneath* the handlers, where nothing knows about
/// Iceberg: the router answering `404` for an unrouted path or `405` for the
/// wrong method, the body-limit layer answering `413`, the timeout layer
/// answering `504`. Each of those sends a bare status with an empty body.
///
/// A client reads `error.message` out of JSON. Given an empty body it reports a
/// parse failure, so "you sent a `PUT` where this endpoint takes `POST`" arrives
/// as an unhandled client-side error.
///
/// A router fallback would cover the router's two cases and none of the layers'.
/// Sitting outermost covers whatever any of them produced, including layers
/// added later.
///
/// # Only a body-less response is filled in
///
/// Presence of `Content-Type` is what distinguishes the two, and it is exact
/// rather than a heuristic: everything this server writes deliberately sets one —
/// `AppError` sets `application/json`, `/health` and `/ready` their own JSON,
/// `/metrics` the Prometheus text type — and the bare statuses a router or a
/// tower layer produces set none, because they have nothing to describe. So a
/// response that already says what it is passes through untouched.
async fn iceberg_error_envelope(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::body::Body;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    let response = next.run(request).await;
    let status = response.status();

    if !status.is_client_error() && !status.is_server_error() {
        return response;
    }
    if response.headers().contains_key(header::CONTENT_TYPE) {
        return response;
    }

    // Named from the status, because that is all there is to go on: the layer
    // that produced it is gone by now. The message says what the caller can do
    // about it, which for the two router cases means pointing at the list that
    // answers "what does this server serve".
    let (error_type, message) = match status {
        StatusCode::NOT_FOUND => (
            crate::error::NOT_FOUND_TYPE,
            "This path is not part of this catalog's API. `GET /v1/config` lists the \
             endpoints this server implements.",
        ),
        StatusCode::METHOD_NOT_ALLOWED => (
            crate::error::METHOD_NOT_ALLOWED_TYPE,
            "This path exists but does not accept that method. `GET /v1/config` lists \
             each endpoint with the verb it takes.",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => (
            "BadRequestException",
            "The request body is larger than this catalog accepts.",
        ),
        // Not `408`, which blames the client and promises nothing happened. A
        // commit cut off here may have landed, and `504` is what makes an
        // Iceberg client go and look instead of deleting the files it wrote.
        StatusCode::GATEWAY_TIMEOUT => (
            crate::error::COMMIT_STATE_UNKNOWN_TYPE,
            "The request took longer than this catalog allows. If it was a change, it may \
             still have been made: check before trying again.",
        ),
        _ => ("InternalServerError", "The request could not be served."),
    };

    let body = serde_json::json!({
        "error": { "message": message, "type": error_type, "code": status.as_u16() }
    });

    // The original headers are kept — a request id, the security headers, the
    // CORS headers a browser needs to *read* this error at all — and only the
    // body and its content type are replaced.
    let (mut parts, _) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    (parts, Body::from(body.to_string())).into_response()
}

// ============================================================================
// App State
// ============================================================================

/// This server's own warehouse.
///
/// A newtype rather than a `String`, and deliberately without `Display` or
/// `Deref`, so it cannot be passed anywhere a warehouse is expected. Under
/// federation there is no such thing as *the* warehouse — each mount has its
/// own — and reaching for this one compiles perfectly while checking a
/// client-supplied location against the wrong warehouse, or building a view's
/// default location in it.
///
/// The two accessors name the only situations where "this server's own" is the
/// right question. Anything else wants [`AppState::warehouse_for`], and now has
/// to say so to the type checker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultWarehouse(String);

impl DefaultWarehouse {
    /// Wraps the configured warehouse.
    pub fn new(location: impl Into<String>) -> Self {
        Self(location.into())
    }

    /// The value `GET /v1/config` advertises as `overrides.warehouse`.
    ///
    /// The override names the catalog a client is talking to, and no namespace
    /// is in scope to resolve a mount's warehouse from. It is the default, not
    /// a claim that everything lives there.
    pub fn advertised(&self) -> &str {
        &self.0
    }

    /// The warehouse to use when a catalog declares none of its own.
    ///
    /// Only [`AppState::warehouse_for`] should call this; it is the tail of
    /// that resolution, not a way around it.
    pub fn as_fallback(&self) -> &str {
        &self.0
    }
}

/// Everything needed to administer policy at runtime.
///
/// Absent for a deployment whose authorizer does not evaluate policy — the
/// `--no-auth` development mode — where the management endpoints answer `501`
/// rather than pretending to administer something nothing consults.
#[derive(Clone)]
pub struct PolicyAdmin {
    /// The append-only log of policy revisions.
    pub store: Arc<dyn crate::auth::policy_store::PolicyStore>,
    /// The live authorizer, so a change takes effect without a restart.
    pub authorizer: Arc<crate::auth::reloadable::ReloadableAuthorizer>,
    /// Keeps the replica in step with the store; stops when the last clone of
    /// this state is dropped.
    ///
    /// [`App::shutdown`] stops it sooner, and waits for it.
    poller: Arc<crate::auth::reloadable::PolicyPoller>,
}

impl std::fmt::Debug for PolicyAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyAdmin")
            .field("loaded_sequence", &self.authorizer.loaded_sequence())
            .finish_non_exhaustive()
    }
}

/// Shared application state passed to all request handlers.
#[derive(Clone)]
pub struct AppState {
    /// The authenticator for validating credentials.
    pub authenticator: Arc<dyn Authenticator>,
    /// The authorizer for checking permissions.
    pub authorizer: Arc<dyn Authorizer>,
    /// The Iceberg catalog implementation with extended commit capabilities.
    pub catalog: Arc<dyn CatalogStore>,
    /// Storage credential provider for vending temporary credentials.
    pub credential_provider: Arc<dyn StorageCredentialProvider>,
    /// Signs individual storage requests, for clients that hold no credential.
    pub request_signer: Arc<dyn crate::credentials::RequestSigner>,
    /// How the sign endpoint reads storage addresses, and whether it is served.
    pub signing: crate::catalog::v1::sign::SigningEndpointConfig,
    /// Whether `GET …/tables/{table}/credentials` can succeed anywhere in this
    /// catalog.
    ///
    /// True only when the credential provider covers **every** warehouse this
    /// server serves, because `endpoints` in the config response is one list
    /// describing one catalog and a client feature-detects from it once — the
    /// same intersection rule [`Capabilities`] follows across mounts.
    ///
    /// It gates advertisement only. The endpoint stays routed and still answers
    /// per request, so a deployment whose provider covers some warehouses and
    /// not others keeps working on the ones it covers; what it stops doing is
    /// *promising* an endpoint that fails on the rest.
    ///
    /// [`Capabilities`]: crate::catalog::Capabilities
    pub vending: bool,
    /// Rate limiter for protecting against DoS and brute-force attacks.
    pub rate_limiter: Arc<RateLimiter>,
    /// How the caller's address is worked out from the connection and its
    /// forwarding headers. One answer, read by rate limiting, by
    /// `context.source_ip`, and by the audit trail.
    pub remote_ip: crate::remote_ip::RemoteIp,
    /// Idempotency cache for preventing duplicate request processing.
    pub idempotency_cache: Arc<IdempotencyCache>,
    /// Prometheus metrics registry for observability.
    pub metrics: Arc<MetricsRegistry>,
    /// The last readiness probe, reused for a moment by `/ready`.
    pub readiness: Arc<crate::observability::health::ReadinessCache>,
    /// Where authorization decisions are recorded.
    pub auditor: Arc<crate::auth::Auditor>,
    /// Where table-change CloudEvents go, when configured.
    pub events: Option<crate::events::Events>,
    /// The longest term a grant may run, in days (`[grants] max_days`).
    pub grant_max_days: u32,
    /// Fallback warehouse, for a namespace whose catalog declares none.
    ///
    /// **Prefer [`warehouse_for`](Self::warehouse_for).** Under federation this
    /// is not "the" warehouse — each mount has its own, and a table created in a
    /// mount belongs in that one. Reading this field where a namespace is in
    /// scope confines a location to the wrong warehouse, or builds a default
    /// location in it.
    ///
    /// Legitimate uses are the ones that genuinely mean *this server's own*:
    /// the `warehouse` override in `GET /v1/config`, and the fallback inside
    /// `warehouse_for` itself. Its type enforces that.
    pub default_warehouse: DefaultWarehouse,
    /// Default tenant ID for single-tenant deployments.
    pub default_tenant_id: String,
    /// The identity provider's token endpoint, advertised to clients.
    pub oauth2_server_uri: Option<String>,
    /// Runtime policy administration, when this deployment evaluates policy.
    pub policy_admin: Option<PolicyAdmin>,
    /// What every mount supports: the **intersection**, and the only thing
    /// `/v1/config` may honestly advertise.
    ///
    /// **Not what a handler refuses on.** A refusal is per-request, so the set
    /// that governs one is
    /// [`CatalogStore::capabilities_for`](crate::catalog::CatalogStore::capabilities_for)
    /// for the namespace being addressed. Reading this instead compiles, is one
    /// line shorter, and makes a single read-only `rest` mount switch an
    /// operation off for every native table in the catalog — which is the
    /// opposite of what the intersection rule promises.
    pub capabilities: crate::catalog::Capabilities,
    /// How far inside the warehouse a client may put a resource's files.
    ///
    /// Read through [`location_bound`](Self::location_bound), never directly:
    /// the scope is half the rule and the warehouse governing the namespace is
    /// the other half, and a caller that assembled them itself would be a second
    /// place for the two to disagree.
    pub location_scope: crate::location::LocationScope,
}

impl AppState {
    /// Announces a table change, when `[events]` is configured.
    pub(crate) fn table_changed(
        &self,
        kind: &'static str,
        owner: &str,
        table: &iceberg::TableIdent,
        metadata_location: Option<&str>,
    ) {
        if let Some(events) = &self.events {
            events.table_changed(crate::events::TableChange {
                kind,
                tenant: owner,
                namespace: table.namespace().as_ref(),
                name: table.name(),
                metadata_location,
            });
        }
    }

    /// The warehouse governing `namespace`.
    ///
    /// The answer differs per namespace once mounts exist, so this asks the
    /// catalog rather than assuming. Falls back to
    /// [`default_warehouse`](Self::default_warehouse) for a backend that
    /// declares none — a remote mount, which stores nothing of its own.
    ///
    /// Every location decision goes through here: the confinement check that
    /// keeps a client-supplied location inside a warehouse, and the default
    /// location a view is created at.
    pub async fn warehouse_for(&self, namespace: &iceberg::NamespaceIdent) -> String {
        self.catalog
            .warehouse_for(namespace)
            .await
            .unwrap_or_else(|| self.default_warehouse.as_fallback().to_string())
    }

    /// The prefix a client-supplied location for `name` in `namespace` must sit
    /// inside.
    ///
    /// The single entry point for every location a request carries: the
    /// `location` on `createTable` and `createView`, the four a `commitTable`
    /// carries, the one a `commitView` does, and the location a registered
    /// metadata document declares. One value, built once per request, so those
    /// callers cannot each decide the rule for themselves.
    ///
    /// See [`LocationScope`](crate::location::LocationScope) for what the bound
    /// is and why its default is the tight one.
    pub async fn location_bound(
        &self,
        namespace: &iceberg::NamespaceIdent,
        name: &str,
    ) -> crate::location::LocationBound {
        let warehouse = self.warehouse_for(namespace).await;
        // Routed, because a mount lays out the namespace it holds without the
        // mount name this server addresses it by. A backend that stores nothing
        // — a `rest` mount — answers `None`, and this server's own layout is the
        // honest fallback: such a mount refuses every write on capability
        // grounds long before a location reaches a check.
        let prefix = self
            .catalog
            .namespace_prefix_for(namespace)
            .unwrap_or_else(|| crate::location::namespace_prefix(&warehouse, namespace.as_ref()));

        crate::location::LocationBound::new(self.location_scope, &warehouse, &prefix, name)
    }

    /// Whether `location` is storage this server manages **for this namespace**.
    ///
    /// # Why the question is per-namespace and not per-server
    ///
    /// Storage access — a vended credential, a signed request — is scoped to a
    /// table's `location`, and that location is whatever the catalog holding the
    /// table reported. For the native catalog that is this server's own record.
    /// For a **mount** it is somebody else's catalog, which is treated as
    /// untrusted input because it sits on the request path of every call into
    /// its subtree.
    ///
    /// Asking only "is this inside *a* warehouse I manage" is not enough, and the
    /// gap is exactly the confused deputy one layer out: a remote that reported a
    /// table whose location points into **this** server's warehouse would have a
    /// credential minted for it, scoped to another tenant's prefix, for a caller
    /// who only ever had `Read` on the mount. The union of managed warehouses
    /// passes that; the warehouse governing *that namespace* does not.
    ///
    /// # A namespace with no declared warehouse gets nothing
    ///
    /// [`Self::warehouse_for`] falls back to this server's own warehouse, which
    /// is right for building a default location and wrong here — the fallback is
    /// the whole hole. A `rest` mount stores nothing and declares no warehouse,
    /// so the honest answer for its tables is that this server manages none of
    /// their storage, which is also the rule the signing endpoint applies to a
    /// mount.
    pub async fn manages_storage_for(
        &self,
        namespace: &iceberg::NamespaceIdent,
        location: &str,
    ) -> bool {
        self.catalog
            .warehouse_for(namespace)
            .await
            .is_some_and(|warehouse| crate::location::is_within(&warehouse, location))
    }

    /// Returns the default tenant ID.
    pub fn default_tenant_id(&self) -> &str {
        &self.default_tenant_id
    }
}

// ============================================================================
// App
// ============================================================================

/// The main application structure.
///
/// Use `App::builder()` to construct an App with the desired configuration.
#[derive(Clone)]
pub struct App {
    app_state: AppState,
    cors_config: CorsConfig,
    /// Whether `/ui` is served. Only meaningful with the `ui` feature.
    #[cfg_attr(not(feature = "ui"), allow(dead_code))]
    console: bool,
    /// No authenticator was configured.
    anonymous: bool,
    /// Asked for with [`AppBuilder::with_open_access`].
    open_access: bool,
}

impl App {
    /// Creates a new App builder.
    pub fn builder() -> AppBuilder {
        AppBuilder::default()
    }

    /// Returns the shared application state.
    pub fn state(&self) -> &AppState {
        &self.app_state
    }

    /// The catalog as Rust, acting as `principal`.
    ///
    /// This is the in-process form of the product: the same operations the REST
    /// handlers expose, authorized by the same [`guard`], with no router and no
    /// serialisation. Authentication is the host's — it has already established
    /// who the caller is, and should not have to attach a JWKS client to say so.
    ///
    /// A policy reading `context.source_ip` fails closed here unless the host
    /// supplies it with
    /// [`Session::with_request_context`](crate::catalog::Session::with_request_context),
    /// which is correct: an in-process call has no connection behind it.
    ///
    /// [`guard`]: crate::catalog::v1::guard
    pub fn as_principal(&self, principal: crate::auth::Principal) -> crate::catalog::Session {
        crate::catalog::Session::new(self.app_state.clone(), principal)
    }

    /// Finishes background work and lets go of what the catalog holds.
    ///
    /// Waits for changes whose clients have gone, stops following the policy
    /// store, closes the catalog — deletions still running, the database file or
    /// its connections — delivers queued events and flushes the audit trail.
    /// Each step is bounded, so this ends within half a minute whatever the
    /// storage does. When it returns, an embedded
    /// catalog's file can be opened again, by this process or another.
    ///
    /// Dropping the app is not a substitute: a router, a session and every open
    /// connection hold a clone, and the file stays locked until the last is gone.
    ///
    /// Call it once nothing is being served. It covers every clone of this app:
    /// a catalog call made afterwards fails with
    /// [`CatalogUnavailable::Closed`](crate::catalog::CatalogUnavailable). Calling it twice is not
    /// an error.
    pub async fn shutdown(&self) {
        const CHANGES: Duration = Duration::from_secs(10);
        if !self.app_state.idempotency_cache.settled(CHANGES).await {
            tracing::warn!("Changes were still in progress at shutdown and are cut off");
        }
        if let Some(admin) = &self.app_state.policy_admin {
            admin.poller.stop().await;
        }
        self.app_state.catalog.close().await;
        if let Some(events) = &self.app_state.events {
            events.close().await;
        }
        if let Err(e) = self.app_state.auditor.flush() {
            tracing::error!(error = %e, "The audit trail could not be flushed");
        }
    }

    /// Converts the App into an Axum Router ready for serving.
    pub fn into_router(self) -> Router {
        use crate::auth::{AuthState, auth_middleware, routes as auth_routes};
        use crate::observability;
        use axum::middleware;
        use tower_http::limit::RequestBodyLimitLayer;
        use tower_http::set_header::SetResponseHeaderLayer;
        use tower_http::timeout::TimeoutLayer;

        // The middleware writes through the *same* auditor the catalog guard
        // does. One trail: a deployment must not have to read two files to
        // learn who authenticated and what they were then allowed to do.
        let metrics = self.app_state.metrics.clone();
        if self.anonymous && !self.open_access {
            // Said where it matters: a host that only calls `as_principal`
            // authenticates its own callers and never gets here.
            tracing::warn!(
                "No authentication is configured, so every request is anonymous, and the \
                 default policies grant an anonymous caller nothing. Configure OIDC \
                 (`with_jwt_config`), API keys (`with_api_keys`) or your own \
                 `with_authenticator`."
            );
        }

        let auth_state = AuthState::with_rate_limiter(
            self.app_state.authenticator.clone(),
            self.app_state.rate_limiter.clone(),
        )
        .with_remote_ip(self.app_state.remote_ip.clone())
        .with_auditor(self.app_state.auditor.clone());

        let catalog_routes = catalog::create_routes(self.app_state.clone());
        let config_routes = config::create_routes(self.app_state.clone());
        let auth_context_routes = auth_routes::create_routes(self.app_state.clone());
        // Rustberg's own administration surface, deliberately outside `/v1`
        // so `GET /v1/config` stays a complete description of the Iceberg API.
        let management_routes = crate::management::create_routes(self.app_state.clone());
        let health_routes = observability::create_health_routes(Arc::new(self.app_state.clone()));
        let metrics_routes =
            observability::metrics::create_routes(Arc::new(self.app_state.clone()));

        // Default request body limit: 10MB
        // This prevents memory exhaustion from oversized requests
        const MAX_REQUEST_BODY_SIZE: usize = 10 * 1024 * 1024; // 10MB

        // Request timeout: 30 seconds
        // Protects against slowloris attacks and resource exhaustion
        const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

        // Request ID header for distributed tracing
        let x_request_id = HeaderName::from_static("x-request-id");

        // Only an explicit `*` is permissive. An empty list means no cross-origin
        // access, which is the default — see `default_allowed_origins`.
        if self.cors_config.allowed_origins.iter().any(|o| o == "*") {
            tracing::warn!(
                "CORS is configured to allow all origins. \
                 For production, restrict allowed_origins in configuration."
            );
        }

        let cors = self.build_cors_layer(&x_request_id);

        // Security headers
        // These headers protect against common web vulnerabilities
        let x_content_type_options = SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
        let x_frame_options = SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        );
        // A default rather than an override, for the console's sake: its files must run their own
        // script, so they set their own policy. Every API response sets none, so it still gets this
        // one — `api_responses_keep_default_src_none` holds that.
        let content_security_policy = SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
        // A default rather than an override: catalog responses carry metadata and
        // credentials and must not be cached, but the sign endpoint is required
        // to mark a read signature `private` so a client may reuse it. An
        // overriding layer erased that and turned one signature per file into one
        // per request.
        let cache_control = SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
        let x_xss_protection = SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-xss-protection"),
            HeaderValue::from_static("1; mode=block"),
        );

        // Everything that speaks for a caller, and therefore needs one.
        //
        // Layered onto *these routes only*. A `layer` applies to every route
        // merged above it, so layering auth onto the whole router would make
        // `/health` answer `401` — and a Kubernetes liveness probe carries no
        // credential, so every pod would restart-loop.
        let protected = Router::new()
            .merge(catalog_routes)
            .merge(config_routes)
            .merge(auth_context_routes)
            .nest("/management", management_routes)
            .layer(middleware::from_fn_with_state(auth_state, auth_middleware));

        // Open by design: a liveness probe cannot hold a credential, and a
        // Prometheus scrape should not need one. Neither endpoint reveals
        // catalog contents — `/health` and `/ready` report reachability, and the
        // metrics are aggregate counters with no tenant, namespace or table
        // labels. Restrict them at the network layer if a deployment needs to;
        // the Helm chart's NetworkPolicy is where that belongs.
        let public = Router::new()
            .merge(health_routes)
            .merge(metrics_routes)
            .merge(auth_routes::create_public_routes());

        // Public for the reason a login page is: it has to load before anyone has signed in, and it
        // grants nothing — every request the console makes carries the caller's own credential.
        #[cfg(feature = "ui")]
        let public = if self.console {
            public.merge(crate::ui::routes())
        } else {
            public
        };

        Router::new()
            .merge(public)
            .merge(protected)
            // The one limit: axum's own 2 MB default on extractors would
            // otherwise refuse a commit this server says it accepts.
            // Innermost, so a request that hits a bug is answered `500` and
            // counted, traced and enveloped like any other, instead of closing
            // a connection other requests are using.
            .layer(tower_http::catch_panic::CatchPanicLayer::custom(
                // The panic hook has already written where and why to stderr.
                |_| {
                    axum::response::IntoResponse::into_response(crate::error::AppError::Internal(
                        "a request handler panicked".to_string(),
                    ))
                },
            ))
            .layer(axum::extract::DefaultBodyLimit::disable())
            .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_SIZE))
            .layer(TimeoutLayer::with_status_code(
                axum::http::StatusCode::GATEWAY_TIMEOUT,
                REQUEST_TIMEOUT,
            ))
            // Outside the auth layer, so a CORS preflight — which carries no
            // credentials by design — is answered rather than rejected.
            .layer(cors)
            // Request ID propagation for distributed tracing
            .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
            .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid))
            // Outside `SetRequestIdLayer`, which leaves an existing header alone
            // and only mints when there is none. Every inbound id is taken off
            // here, so the server's id is the only one a record is keyed by; a
            // usable one is kept as the client's, beside it.
            .layer(middleware::from_fn(crate::auth::take_client_request_id))
            // Response compression (gzip, deflate, br)
            .layer(CompressionLayer::new())
            // Security headers (applied to all responses)
            .layer(x_content_type_options)
            .layer(x_frame_options)
            .layer(content_security_policy)
            .layer(cache_control)
            .layer(x_xss_protection)
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(trace::DefaultMakeSpan::new().level(Level::INFO))
                    .on_response(trace::DefaultOnResponse::new().level(Level::INFO)),
            )
            // Outside every layer that can answer, so it sees what each produced.
            .layer(middleware::from_fn(iceberg_error_envelope))
            // Outermost, so refusals and timeouts are counted with the rest.
            .layer(middleware::from_fn_with_state(
                metrics,
                observability::track_requests,
            ))
    }

    /// Builds the CORS layer from the configuration.
    ///
    /// An empty origin list yields a layer that permits no origin, so no
    /// `Access-Control-Allow-Origin` is sent and a browser blocks the response.
    /// Non-browser clients are unaffected — CORS is enforced by the browser, not
    /// by the server.
    ///
    /// A configured origin that fails to parse is **dropped with a warning**,
    /// never widened to `Any`. Falling back to `Any` on an empty parse result
    /// would turn a single typo in one origin into an open policy.
    fn build_cors_layer(&self, x_request_id: &HeaderName) -> CorsLayer {
        use tower_http::cors::AllowOrigin;

        // Parse allowed methods
        let methods: Vec<Method> = self
            .cors_config
            .allowed_methods
            .iter()
            .filter_map(|m| m.parse().ok())
            .collect();

        let methods = if methods.is_empty() {
            vec![
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::HEAD,
                Method::OPTIONS,
            ]
        } else {
            methods
        };

        // Build base CORS layer
        let mut cors = CorsLayer::new()
            .allow_methods(methods)
            .expose_headers([x_request_id.clone()]);

        // Configure allowed origins
        if self.cors_config.allowed_origins.iter().any(|o| o == "*") {
            cors = cors.allow_origin(Any);
        } else {
            let mut origins = Vec::new();
            for origin in &self.cors_config.allowed_origins {
                match origin.parse() {
                    Ok(parsed) => origins.push(parsed),
                    Err(_) => tracing::warn!(
                        origin = %origin,
                        "Ignoring unparseable CORS origin; it will not be allowed"
                    ),
                }
            }
            // An empty list permits nothing. This is the default.
            cors = cors.allow_origin(AllowOrigin::list(origins));
        }

        // Configure allowed headers. Unlike origins, `*` here is the sensible
        // default: the headers an Iceberg client sends are fixed by the spec, and
        // restricting them protects nothing that the origin check does not.
        if self.cors_config.allowed_headers.is_empty()
            || self.cors_config.allowed_headers.iter().any(|h| h == "*")
        {
            cors = cors.allow_headers(Any);
        } else {
            let headers: Vec<HeaderName> = self
                .cors_config
                .allowed_headers
                .iter()
                .filter_map(|h| h.parse().ok())
                .collect();

            if headers.is_empty() {
                cors = cors.allow_headers(Any);
            } else {
                cors = cors.allow_headers(headers);
            }
        }

        cors
    }
}

/// Builds the Cedar authorizer from an optional policy source.
///
/// # Errors
///
/// [`AppError::Internal`] carrying Cedar's own diagnostic when the policies do
/// not parse, do not typecheck, or carry a `@row_filter` that is not a
/// predicate. Serving with an authorization policy the operator believes is
/// active but which does not validate is strictly worse than refusing to start.
///
/// It refuses by *returning* rather than by panicking. `build()` is fallible and
/// `async`, so a panic would reach an embedding host as a thread unwinding out of
/// a future, with Cedar's message — the one naming the line and the reason —
/// flattened into a panic payload. For a validation error the report is most of
/// the value.
fn build_authorizer(policies: Option<&str>) -> Result<CedarAuthorizer, crate::error::AppError> {
    let built = match policies {
        Some(source) => CedarAuthorizer::new(source),
        None => CedarAuthorizer::with_default_policies(),
    };

    built.map_err(|e| {
        crate::error::AppError::Internal(format!(
            "The authorization policies do not validate, so this catalog will not start: {e}"
        ))
    })
}

// ============================================================================
// App Builder
// ============================================================================

/// Builder for constructing an App with custom configuration.
#[derive(Default)]
pub struct AppBuilder {
    /// Whether to serve the console at `/ui`; `None` is on.
    console: Option<bool>,
    catalog: Option<Arc<dyn CatalogStore>>,
    warehouse_location: Option<String>,
    location_scope: crate::location::LocationScope,
    authenticator: Option<Arc<dyn Authenticator>>,
    authorizer: Option<Arc<dyn Authorizer>>,
    credential_provider: Option<Arc<dyn StorageCredentialProvider>>,
    request_signer: Option<Arc<dyn crate::credentials::RequestSigner>>,
    rate_limit_config: Option<RateLimitConfig>,
    trusted_proxies: Vec<String>,
    idempotency_ttl: Option<Duration>,
    default_tenant_id: Option<String>,
    /// Everyone may do everything; see [`Self::with_open_access`].
    open_access: bool,
    jwt_config: Option<JwtConfig>,
    cors_config: Option<CorsConfig>,
    catalog_url: Option<String>,
    /// Cedar policy source; the built-in defaults are used when absent.
    policies: Option<String>,
    /// API keys, supplied by configuration rather than stored.
    api_keys: Vec<crate::auth::ApiKey>,
    /// Where authorization decisions are recorded.
    auditor: Option<Arc<crate::auth::Auditor>>,
    /// Where table-change CloudEvents go.
    events: Option<crate::events::Events>,
    /// The longest term a grant may run, in days.
    grant_max_days: Option<u32>,
    /// The identity provider's token endpoint, advertised to clients.
    oauth2_server_uri: Option<String>,
    /// Credential vending, from the `[credentials]` config section.
    credentials_config: Option<crate::config::server_config::CredentialsConfig>,
    /// Federated mounts, from `[mount.*]`.
    mounts: Vec<crate::catalog::Mount>,
    /// Where policy revisions live, when supplied directly.
    policy_store: Option<Arc<dyn crate::auth::policy_store::PolicyStore>>,
}

impl AppBuilder {
    /// Sets a custom Iceberg catalog implementation.
    ///
    /// The catalog must implement [`CatalogStore`].
    pub fn with_catalog(mut self, catalog: Arc<dyn CatalogStore>) -> Self {
        self.catalog = Some(catalog);
        self
    }

    /// Sets the warehouse location for table storage.
    pub fn with_warehouse_location<S: Into<String>>(mut self, location: S) -> Self {
        self.warehouse_location = Some(location.into());
        self
    }

    /// Sets how far inside the warehouse a client may put a resource's files.
    ///
    /// Defaults to [`LocationScope::Table`](crate::location::LocationScope::Table),
    /// which is what keeps a location-scoped credential a faithful enforcement
    /// of a namespace-scoped grant. Read that type before widening it.
    pub fn with_location_scope(mut self, scope: crate::location::LocationScope) -> Self {
        self.location_scope = scope;
        self
    }

    /// Sets a custom authenticator.
    pub fn with_authenticator(mut self, authenticator: Arc<dyn Authenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Sets a custom authorizer.
    pub fn with_authorizer(mut self, authorizer: Arc<dyn Authorizer>) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Sets a custom storage credential provider.
    ///
    /// Use this to enable credential vending for S3, GCS, or Azure storage.
    pub fn with_credential_provider(
        mut self,
        provider: Arc<dyn StorageCredentialProvider>,
    ) -> Self {
        self.credential_provider = Some(provider);
        self
    }

    /// Sets a custom request signer, for remote signing.
    pub fn with_request_signer(
        mut self,
        signer: Arc<dyn crate::credentials::RequestSigner>,
    ) -> Self {
        self.request_signer = Some(signer);
        self
    }

    /// Configures credential vending from a `[credentials]` section.
    ///
    /// The provider is constructed during [`build`](Self::build), because it
    /// needs the resolved warehouse location to default its allowed prefixes.
    /// An explicit [`with_credential_provider`](Self::with_credential_provider)
    /// takes precedence, so a library embedding Rustberg can supply its own.
    pub fn with_credentials_config(
        mut self,
        config: crate::config::server_config::CredentialsConfig,
    ) -> Self {
        self.credentials_config = Some(config);
        self
    }

    /// Sets where policy revisions are stored.
    ///
    /// Only needed alongside [`with_catalog`](Self::with_catalog): a catalog
    /// Rustberg opens itself also serves as the policy store, but one supplied
    /// from outside is not required to. Without this, such a deployment has no
    /// runtime policy administration and the management endpoints say so.
    ///
    /// The two may be the same object — [`RedbCatalog`](crate::catalog::RedbCatalog)
    /// and `PostgresCatalog` implement both traits, which is what keeps a
    /// deployment to one database to back up.
    pub fn with_policy_store(
        mut self,
        store: Arc<dyn crate::auth::policy_store::PolicyStore>,
    ) -> Self {
        self.policy_store = Some(store);
        self
    }

    /// Adds federated mounts.
    ///
    /// Each mount claims a top-level namespace; everything beneath it is served
    /// by that backend. Mounting is additive — names no mount claims still reach
    /// the catalog underneath.
    pub fn with_mounts(mut self, mounts: Vec<crate::catalog::Mount>) -> Self {
        self.mounts = mounts;
        self
    }

    /// Sets rate limiting configuration.
    ///
    /// Use this to configure per-IP and per-tenant rate limits.
    /// Trusts the given address ranges as forwarding infrastructure.
    ///
    /// Without this, the caller's address is always the TCP peer and
    /// `X-Forwarded-For` is ignored — the only correct default for a server
    /// that may be exposed directly. See [`crate::remote_ip`] for why the chain
    /// is walked from the right rather than read from the left.
    pub fn with_trusted_proxies<I, S>(mut self, ranges: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.trusted_proxies = ranges.into_iter().map(Into::into).collect();
        self
    }

    /// Limits what one client may spend. The default is to shut out an address
    /// that keeps presenting bad credentials and to limit nothing else.
    pub fn with_rate_limit_config(mut self, config: RateLimitConfig) -> Self {
        self.rate_limit_config = Some(config);
        self
    }

    /// Sets the idempotency cache TTL.
    ///
    /// Use this to configure how long idempotency keys are cached.
    /// Default is 24 hours.
    pub fn with_idempotency_ttl(mut self, ttl: Duration) -> Self {
        self.idempotency_ttl = Some(ttl);
        self
    }

    /// Sets the default tenant ID for single-tenant deployments.
    pub fn with_default_tenant_id<S: Into<String>>(mut self, tenant_id: S) -> Self {
        self.default_tenant_id = Some(tenant_id.into());
        self
    }

    /// Lets every caller do everything, with no authentication and no policy.
    ///
    /// For development and tests; the server's `--no-auth` is this. Building
    /// fails if anything that identifies a caller or decides what one may do is
    /// configured beside it, because one of the two was not meant.
    pub fn with_open_access(mut self) -> Self {
        self.open_access = true;
        self
    }

    /// Configures JWT/OIDC authentication.
    ///
    /// When set, the app will support both API Key and JWT authentication.
    /// JWT authentication is tried first, falling back to API Keys if no JWT is present.
    pub fn with_jwt_config(mut self, config: JwtConfig) -> Self {
        self.jwt_config = Some(config);
        self
    }

    /// Sets the API keys this server accepts.
    ///
    /// Keys are configuration, not state: they arrive from a config file or a
    /// mounted secret and are held only in memory. There is deliberately no key
    /// store — nothing to encrypt at rest, back up, or guard with a
    /// "who may mint keys" policy, and rotation is a config change.
    pub fn with_api_keys(mut self, keys: impl IntoIterator<Item = crate::auth::ApiKey>) -> Self {
        self.api_keys = keys.into_iter().collect();
        self
    }

    /// Advertises the identity provider's OAuth2 token endpoint to clients.
    ///
    /// Sent as `oauth2-server-uri` in `/v1/config`, which is what the Iceberg
    /// spec recommends instead of hosting a token endpoint here.
    pub fn with_oauth2_server_uri(mut self, uri: impl Into<String>) -> Self {
        self.oauth2_server_uri = Some(uri.into());
        self
    }

    /// Sets where authorization decisions are recorded.
    ///
    /// Defaults to discarding them, which suits an embedding host that audits
    /// through its own pipeline. The binary configures a real sink.
    pub fn with_auditor(mut self, auditor: Arc<crate::auth::Auditor>) -> Self {
        self.auditor = Some(auditor);
        self
    }

    /// Sends a CloudEvent for every table change to `events`.
    pub fn with_events(mut self, events: crate::events::Events) -> Self {
        self.events = Some(events);
        self
    }

    /// Caps how long a grant may run, in days. Defaults to 90.
    pub fn with_grant_max_days(mut self, days: u32) -> Self {
        self.grant_max_days = Some(days);
        self
    }

    /// Sets the Cedar policy source.
    ///
    /// Replaces the built-in default policies entirely. Policies are validated
    /// against the schema when the app is built, so a policy that does not
    /// typecheck is a startup failure rather than a rule that never matches.
    pub fn with_policies<S: Into<String>>(mut self, policies: S) -> Self {
        self.policies = Some(policies.into());
        self
    }

    /// Serves the console at `/ui` (the default), or not. Has no effect without the `ui` feature.
    pub fn with_console(mut self, enabled: bool) -> Self {
        self.console = Some(enabled);
        self
    }

    /// Sets CORS configuration.
    ///
    /// Use this to configure Cross-Origin Resource Sharing (CORS) policy.
    /// By default no origin is allowed, so a browser on another site cannot
    /// read a response. A client that is not a browser is unaffected.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use rustberg::App;
    /// use rustberg::config::CorsConfig;
    ///
    /// let cors = CorsConfig {
    ///     allowed_origins: vec!["https://your-domain.com".to_string()],
    ///     allowed_methods: vec!["GET".to_string(), "POST".to_string()],
    ///     allowed_headers: vec!["Authorization".to_string(), "Content-Type".to_string()],
    /// };
    /// # async fn example(cors: CorsConfig) {
    /// let app = App::builder().with_cors_config(cors).build().await.unwrap();
    /// # }
    /// ```
    pub fn with_cors_config(mut self, config: CorsConfig) -> Self {
        self.cors_config = Some(config);
        self
    }

    /// Sets where the catalog database lives.
    ///
    /// The catalog is a local redb file, so only two forms are accepted:
    /// - `file:///path/to/dir` — a directory holding `catalog.redb`
    /// - `memory://` — ephemeral, for tests
    ///
    /// Object-store URLs are rejected at build time. The *warehouse* is
    /// separate and may live on any compiled-in scheme — see
    /// [`with_warehouse_location`](Self::with_warehouse_location).
    ///
    /// Leaving this unset gives an ephemeral catalog in a temp directory, which
    /// is only appropriate for tests.
    ///
    /// # Example
    /// ```no_run
    /// use rustberg::App;
    ///
    /// # async fn example() {
    /// let app = App::builder()
    ///     .with_catalog_url("file:///var/lib/rustberg/data")
    ///     .build().await.unwrap();
    /// # }
    /// ```
    pub fn with_catalog_url<S: Into<String>>(mut self, url: S) -> Self {
        self.catalog_url = Some(url.into());
        self
    }

    /// Creates the catalog for a catalog URL.
    ///
    /// `memory://` (or no URL) gives an ephemeral catalog for tests; anything
    /// else is a redb file path, and the warehouse may live on any storage
    /// scheme compiled in.
    async fn create_all_stores(
        catalog_url: Option<&str>,
        warehouse_location: &str,
        location_scope: crate::location::LocationScope,
    ) -> Result<
        (
            Arc<dyn CatalogStore>,
            Option<Arc<dyn crate::auth::policy_store::PolicyStore>>,
            Option<Arc<dyn crate::catalog::v1::idempotency::SharedIdempotencyStore>>,
        ),
        crate::error::AppError,
    > {
        use crate::catalog::RedbCatalog;

        #[cfg(feature = "catalog-postgres")]
        if let Some(url) = catalog_url
            && crate::catalog::PostgresCatalog::handles(url)
        {
            tracing::info!("Opening Postgres catalog");
            let catalog = crate::catalog::PostgresCatalog::connect(url, warehouse_location)
                .await?
                .with_location_scope(location_scope);
            // One handle serving all three traits, so a deployment has one
            // database to configure, back up and make durable.
            let catalog = Arc::new(catalog);
            return Ok((
                catalog.clone() as Arc<dyn CatalogStore>,
                Some(catalog.clone() as Arc<dyn crate::auth::policy_store::PolicyStore>),
                Some(catalog as Arc<dyn crate::catalog::v1::idempotency::SharedIdempotencyStore>),
            ));
        }

        let db_path = match catalog_url {
            Some("memory://") | None => {
                if catalog_url.is_none() {
                    tracing::warn!(
                        "No catalog URL configured; using an ephemeral temp catalog. \
                         All state is lost on shutdown. Set `storage.catalog_url`."
                    );
                }
                std::env::temp_dir()
                    .join(format!("rustberg-{}", uuid::Uuid::new_v4()))
                    .join("catalog.redb")
            }
            Some(url) => {
                let base = crate::location::path_from_url(url);
                if base.contains("://") {
                    // The scheme only: the rest of a URL can hold a password.
                    let scheme = base.split("://").next().unwrap_or_default();
                    return Err(crate::error::AppError::Internal(format!(
                        "Unsupported catalog URL '{scheme}://…'. The catalog is a local redb file \
                         (or Postgres, with the `catalog-postgres` feature); \
                         use `file:///path` or `memory://`. The *warehouse* may still live on \
                         object storage."
                    )));
                }
                std::path::PathBuf::from(base).join("catalog.redb")
            }
        };

        tracing::info!(path = %db_path.display(), "Opening redb catalog");

        let catalog = RedbCatalog::open(&db_path, warehouse_location)
            .await?
            .with_location_scope(location_scope);

        let catalog = Arc::new(catalog);
        // No shared idempotency store: redb takes an exclusive file lock, so a
        // second replica cannot open it and there is nobody to share with.
        Ok((
            catalog.clone() as Arc<dyn CatalogStore>,
            Some(catalog as Arc<dyn crate::auth::policy_store::PolicyStore>),
            None,
        ))
    }

    /// Builds a mount's backend from its configuration.
    ///
    /// `native` is another Rustberg catalog, a redb file or a Postgres database
    /// with its own warehouse. `rest` is somebody else's catalog, read-only.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown backend, or when the backend cannot be
    /// opened. Both are startup failures: a mount that silently did not load
    /// would make its whole namespace subtree vanish.
    pub async fn build_mount(
        name: &str,
        config: &crate::config::server_config::MountConfig,
        location_scope: crate::location::LocationScope,
    ) -> Result<crate::catalog::Mount, crate::error::AppError> {
        use crate::catalog::{Capabilities, Mount};

        let (store, capabilities): (Arc<dyn CatalogStore>, Capabilities) =
            match config.backend.trim().to_ascii_lowercase().as_str() {
                "native" => {
                    let (store, _policy, _idempotency) = Self::create_all_stores(
                        Some(&config.catalog_url),
                        &config.warehouse_location,
                        location_scope,
                    )
                    .await
                    .map_err(|e| {
                        crate::error::AppError::Internal(format!(
                            "Mount '{name}' could not be opened: {e}"
                        ))
                    })?;

                    // A read-only native mount is refused every mutation rather than
                    // trusted not to attempt one. The point of the flag is that
                    // another system owns that catalog.
                    let capabilities = if config.read_only {
                        Capabilities::read_only()
                    } else {
                        Capabilities::full()
                    };
                    (store, capabilities)
                }

                "rest" => {
                    // Read from the environment, so the config file holds no
                    // credential.
                    let token = match config.token_env.as_deref() {
                        Some(var) => Some(crate::config::secret::from_env(
                            var,
                            &format!("mount.{name}.token_env"),
                        )?),
                        None => None,
                    };

                    let remote = crate::catalog::RestCatalog::connect(
                        &config.catalog_url,
                        config.warehouse.as_deref(),
                        token,
                    )
                    .await
                    .map_err(|e| {
                        crate::error::AppError::Internal(format!(
                            "Mount '{name}' could not connect: {e}"
                        ))
                    })?;

                    // Negotiated from the remote's own config response rather than
                    // assumed: a remote serving no views produces a mount reporting
                    // none, instead of one that offers them and fails on use.
                    let capabilities = remote.capabilities();
                    (Arc::new(remote) as Arc<dyn CatalogStore>, capabilities)
                }

                other => {
                    return Err(crate::error::AppError::Internal(format!(
                        "Mount '{name}' names backend '{other}', which does not exist. \
                     Supported backends: native, rest."
                    )));
                }
            };

        // Only a backend that stores something has a warehouse. A `rest` mount
        // reads from a catalog Rustberg does not own, so it contributes no
        // prefix that credentials may be vended for.
        let warehouse = match config.backend.trim().to_ascii_lowercase().as_str() {
            "rest" => None,
            _ => Some(config.warehouse_location.clone()),
        };

        Ok(Mount {
            name: name.to_string(),
            store,
            capabilities,
            owner: config.owner.clone(),
            warehouse,
        })
    }

    /// Loads the policy set from the store, seeding it when empty.
    ///
    /// # Precedence, and why the store wins
    ///
    /// A configured policy file **seeds an empty store** and is then no longer
    /// authoritative. The alternative — file wins on every start — would
    /// silently discard every change made through the API the moment a pod
    /// restarted, which is a data-loss bug wearing a configuration hat.
    ///
    /// Divergence between the two is logged loudly at startup, because an
    /// operator who edits the file and restarts expecting it to apply is
    /// otherwise left with no signal at all.
    ///
    /// # Errors
    ///
    /// Refuses to start when the effective policy set permits nothing. An
    /// authenticated deployment whose policy set is empty accepts nobody — for
    /// anything, including fixing the policy set — so coming up would produce a
    /// server that cannot be recovered without a restart it did not ask for.
    async fn load_policy_admin(
        store: Arc<dyn crate::auth::policy_store::PolicyStore>,
        configured: Option<&str>,
    ) -> Result<PolicyAdmin, crate::error::AppError> {
        use crate::auth::DEFAULT_POLICIES;
        use crate::auth::policy_store::version_of;
        use crate::auth::reloadable::ReloadableAuthorizer;

        let revision = match store.current().await? {
            Some(current) => {
                if let Some(configured) = configured
                    && version_of(configured) != current.version
                {
                    tracing::warn!(
                        stored_version = %current.version,
                        stored_sequence = current.sequence,
                        "The configured policy file differs from the stored policy set, \
                         and the STORE is authoritative. The file seeds an empty store \
                         only. Change policy through PUT /management/v1/policies."
                    );
                }
                current
            }
            None => {
                let seed = configured.unwrap_or(DEFAULT_POLICIES);
                let source = if configured.is_some() {
                    "file"
                } else {
                    "defaults"
                };
                // Validated before it is stored: once stored it is revision 1 of an authoritative store, and
                // a correction to the file would no longer be read.
                CedarAuthorizer::new(seed).map_err(|e| {
                    crate::error::AppError::Internal(format!(
                        "The policy {source} is not valid: {e}. Nothing was stored; correct it and start again."
                    ))
                })?;
                let revision = store
                    .append(0, seed, "system:bootstrap", Some("Seeded at startup"))
                    .await?;
                tracing::info!(
                    seeded_from = source,
                    version = %revision.version,
                    "Policy store was empty; seeded it"
                );
                revision
            }
        };

        let authorizer = CedarAuthorizer::new(&revision.source).map_err(|e| {
            crate::error::AppError::Internal(format!(
                "The stored policy set (revision {}) is not usable: {e}. It \
                 typechecked when it was stored, so the schema has changed \
                 underneath it.",
                revision.sequence
            ))
        })?;

        if authorizer.is_empty() {
            return Err(crate::error::AppError::Internal(format!(
                "The policy set (revision {}) contains no policies, so this server would \
                 accept nobody — including anyone trying to fix it. Configure \
                 `server.auth.policy_file`, or start with the built-in defaults.",
                revision.sequence
            )));
        }

        tracing::info!(
            sequence = revision.sequence,
            version = %revision.version,
            "Policy set loaded"
        );

        let authorizer = Arc::new(ReloadableAuthorizer::new(authorizer, revision.sequence));

        // Replicas converge by polling. A single-replica deployment swaps
        // locally on write and never needs this, but it is harmless there and
        // its absence would be silently wrong the moment a second replica
        // appeared.
        // Held, not discarded: a spawned task keeps its own `Arc`s alive, so a
        // forgotten poller outlives the application and goes on querying the
        // database until the process exits.
        let poller = crate::auth::reloadable::spawn_policy_poller(
            store.clone(),
            authorizer.clone(),
            crate::auth::reloadable::POLL_INTERVAL,
        );

        Ok(PolicyAdmin {
            store,
            authorizer,
            poller: Arc::new(poller),
        })
    }

    /// Builds the app: opens the catalog, compiles the policies and attaches
    /// whatever authentication was configured.
    ///
    /// Cedar decides every request, with the built-in policies unless
    /// [`with_policies`](Self::with_policies) or a stored policy set replaces
    /// them. Only [`with_authorizer`](Self::with_authorizer) and
    /// [`with_open_access`](Self::with_open_access) change that.
    ///
    /// Async because opening the catalog is; there is no blocking variant.
    ///
    /// # Errors
    ///
    /// When the catalog cannot be opened, or a setting does not hold up. Nothing
    /// that was asked for is left out quietly.
    pub async fn build(self) -> Result<App, crate::error::AppError> {
        if self.open_access {
            let beside = [
                ("with_authenticator", self.authenticator.is_some()),
                ("with_authorizer", self.authorizer.is_some()),
                ("with_jwt_config", self.jwt_config.is_some()),
                ("with_api_keys", !self.api_keys.is_empty()),
                ("with_policies", self.policies.is_some()),
            ];
            if let Some((name, _)) = beside.iter().find(|(_, set)| *set) {
                return Err(crate::error::AppError::Internal(format!(
                    "`with_open_access` lets everybody do everything, so `{name}` would have \
                     no effect. Remove one of the two."
                )));
            }
        }

        let warehouse_location = crate::location::canonical_warehouse(
            &self.warehouse_location.unwrap_or_else(temp_path),
        );
        let default_tenant_id = self
            .default_tenant_id
            .unwrap_or_else(|| "default".to_string());

        // A catalog Rustberg opens is also the policy store. One supplied from
        // outside is not required to be, so such a deployment gets runtime
        // policy administration only if it also supplies a store — otherwise the
        // management endpoints say it is unavailable rather than half-working.
        let (catalog, opened_policy_store, shared_idempotency) = match self.catalog {
            Some(catalog) => (catalog, None, None),
            None => {
                Self::create_all_stores(
                    self.catalog_url.as_deref(),
                    &warehouse_location,
                    self.location_scope,
                )
                .await?
            }
        };
        let policy_store = self.policy_store.or(opened_policy_store);

        // Mounts layer over whatever catalog was built, so adding one does not
        // disturb the namespaces that were already there.
        let mut capabilities = crate::catalog::Capabilities::full();
        // Every warehouse this server manages, which is what credential vending
        // may be scoped to. A mount's warehouse missing from here would make its
        // tables silently un-credentialed: the provider refuses, the request
        // still succeeds, and the client gets metadata it cannot read.
        let mut managed_warehouses = vec![warehouse_location.clone()];
        let catalog: Arc<dyn CatalogStore> = if self.mounts.is_empty() {
            catalog
        } else {
            let names: Vec<String> = self.mounts.iter().map(|m| m.name.clone()).collect();
            let federated = crate::catalog::FederatedCatalog::new(catalog, self.mounts)
                .map_err(|e| crate::error::AppError::Internal(format!("Invalid mounts: {e}")))?;
            // A mount whose name already exists underneath would hide it, and a
            // subtree that silently does not exist is worse than a server that
            // refuses to start — the same rule C1 applies to a mount that cannot
            // be opened.
            federated
                .ensure_no_shadowing()
                .await
                .map_err(|e| crate::error::AppError::Internal(e.to_string()))?;
            capabilities = federated.effective_capabilities();
            managed_warehouses = federated.warehouses(&warehouse_location);
            tracing::info!(
                mounts = ?names,
                ?capabilities,
                "Federating mounted catalogs"
            );
            Arc::new(federated)
        };

        // Every configured mechanism, tried in order: an explicitly supplied
        // authenticator wins outright, then OIDC/JWT, then API keys.
        //
        // Assembled from what was configured, never from one of its inputs. A
        // chain keyed on "is there an API key store" answers the wrong question:
        // a host that configures OIDC alone has no key store, and would fall
        // through to a fallback that authenticates nobody while its own
        // configuration says otherwise. A mechanism that was asked for and does
        // not attach is a startup failure rather than an open door.
        let mut mechanisms: Vec<Arc<dyn Authenticator>> = Vec::new();
        if let Some(explicit) = self.authenticator {
            mechanisms.push(explicit);
        }
        if let Some(cfg) = self.jwt_config {
            // A `Result` builder has no business panicking on a configuration
            // value: an unreachable JWKS URL or a missing audience is an
            // operator error to report, not a crash to debug from a backtrace.
            mechanisms.push(Arc::new(JwtAuthenticator::new(cfg).map_err(|e| {
                crate::error::AppError::Internal(format!(
                    "OIDC/JWT authentication was configured but could not be built: {e}"
                ))
            })?));
        }
        if !self.api_keys.is_empty() {
            mechanisms.push(Arc::new(ApiKeyAuthenticator::new(Arc::new(
                InMemoryApiKeyStore::with_keys(self.api_keys),
            ))));
        }

        let anonymous = mechanisms.is_empty();
        let authenticator: Arc<dyn Authenticator> = if mechanisms.is_empty() {
            // Nothing to check, so everybody is anonymous, and policy decides
            // what that may do. `into_router` says so in the log.
            Arc::new(AllowAllAuthenticator)
        } else if mechanisms.len() == 1 {
            mechanisms.remove(0)
        } else {
            Arc::new(ChainAuthenticator::new(mechanisms))
        };

        let (authorizer, policy_admin): (Arc<dyn Authorizer>, Option<PolicyAdmin>) = match self
            .authorizer
        {
            // An explicitly supplied authorizer always wins, and is not
            // administrable: Rustberg does not know how to rebuild it.
            Some(authorizer) => (authorizer, None),
            None if self.open_access => (Arc::new(AllowAllAuthorizer), None),
            None => match policy_store {
                Some(store) => {
                    let admin = Self::load_policy_admin(store, self.policies.as_deref()).await?;
                    let authorizer = admin.authorizer.clone() as Arc<dyn Authorizer>;
                    (authorizer, Some(admin))
                }
                // Cedar without a store: policy is whatever was configured,
                // and changing it is a restart.
                None => (
                    Arc::new(build_authorizer(self.policies.as_deref())?) as Arc<dyn Authorizer>,
                    None,
                ),
            },
        };

        // Parsed here rather than at first use: a range nobody can read is a
        // startup failure, because the alternative is attributing every request
        // to the proxy's own address and looking like working software.
        let remote_ip = crate::remote_ip::RemoteIp::behind(&self.trusted_proxies)?;

        let rate_limiter = Arc::new(RateLimiter::new(self.rate_limit_config.unwrap_or_default()));

        // An explicitly supplied provider wins; otherwise the `[credentials]`
        // section decides. It is resolved here rather than at the call site
        // because defaulting the allowed prefixes needs the warehouse location,
        // which is only settled by this point.
        let credential_provider: Arc<dyn StorageCredentialProvider> = match self.credential_provider
        {
            Some(provider) => provider,
            None => match self.credentials_config.as_ref() {
                Some(config) => {
                    crate::credentials::build_credential_provider(config, &managed_warehouses)
                        .await?
                }
                None => Arc::new(NoopCredentialProvider::new()),
            },
        };

        // Signing is configured alongside vending and is independent of it: a
        // deployment may offer either, both or neither.
        let signing_config = self
            .credentials_config
            .as_ref()
            .and_then(|config| config.signing.clone())
            .unwrap_or_default();

        let request_signer: Arc<dyn crate::credentials::RequestSigner> = match self.request_signer {
            Some(signer) => signer,
            None => match self.credentials_config.as_ref() {
                Some(config) => {
                    crate::credentials::build_request_signer(config, &managed_warehouses).await?
                }
                None => Arc::new(crate::credentials::NoopRequestSigner),
            },
        };

        let signing = crate::catalog::v1::sign::SigningEndpointConfig {
            // A host that supplied its own signer means to serve the endpoint,
            // whether or not it wrote a `[credentials.signing]` section.
            enabled: signing_config.enabled || !request_signer.allowed_prefixes().is_empty(),
            ..crate::catalog::v1::sign::SigningEndpointConfig::new(
                &signing_config,
                crate::catalog::file_io::storage_properties(),
                self.credentials_config
                    .as_ref()
                    .and_then(|config| config.aws.as_ref())
                    .map(|aws| aws.region.as_str()),
            )?
        };

        // Advertised only where it works everywhere — see `AppState::vending`.
        // A provider that covers no warehouse at all is the ordinary
        // uncredentialed deployment, and `all` over an empty list would call
        // that one supported.
        let vending = !managed_warehouses.is_empty()
            && managed_warehouses
                .iter()
                .all(|warehouse| credential_provider.supports_location(warehouse));

        let app_state = AppState {
            authenticator,
            authorizer,
            catalog,
            credential_provider,
            request_signer,
            signing,
            vending,
            rate_limiter,
            remote_ip,
            idempotency_cache: Arc::new({
                let cache = IdempotencyCache::new(
                    self.idempotency_ttl.unwrap_or(crate::catalog::DEFAULT_TTL),
                );
                match shared_idempotency {
                    Some(store) => cache.with_shared_store(store),
                    None => cache,
                }
            }),
            metrics: Arc::new(MetricsRegistry::new()),
            readiness: Arc::default(),
            auditor: self
                .auditor
                .unwrap_or_else(|| Arc::new(crate::auth::Auditor::disabled())),
            events: self.events,
            grant_max_days: self.grant_max_days.unwrap_or(90),
            default_warehouse: DefaultWarehouse::new(warehouse_location),
            location_scope: self.location_scope,
            default_tenant_id,
            oauth2_server_uri: self.oauth2_server_uri,
            policy_admin,
            capabilities,
        };

        Ok(App {
            app_state,
            cors_config: self.cors_config.unwrap_or_default(),
            console: self.console.unwrap_or(true),
            anonymous,
            open_access: self.open_access,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builds_with_defaults() {
        let app = App::builder()
            .with_warehouse_location(crate::utils::temp_path())
            .build()
            .await
            .unwrap();

        assert!(!app.state().default_warehouse.advertised().is_empty());
        assert_eq!(app.state().default_tenant_id(), "default");
    }

    #[tokio::test]
    async fn honours_the_configured_tenant() {
        let app = App::builder()
            .with_warehouse_location(crate::utils::temp_path())
            .with_default_tenant_id("acme")
            .build()
            .await
            .unwrap();

        assert_eq!(app.state().default_tenant_id(), "acme");
    }

    // ── Authentication attaches, or the build fails ───────────────────────

    fn jwt_config() -> crate::auth::JwtConfig {
        crate::auth::JwtConfig {
            issuer: "https://issuer.example.com".to_string(),
            audiences: vec!["rustberg-api".to_string()],
            jwks_url: Some("https://issuer.example.com/.well-known/jwks.json".to_string()),
            ..Default::default()
        }
    }

    /// Configuring OIDC alone must install the JWT authenticator and a real
    /// authorizer.
    ///
    /// The binary always builds with an API key store, so a fallback keyed on
    /// that store is never exercised there — only on the library surface, which
    /// is documented as carrying the same guarantees as the server.
    #[tokio::test]
    async fn configuring_oidc_alone_still_authenticates_and_authorizes() {
        let app = App::builder()
            .with_warehouse_location(crate::utils::temp_path())
            .with_jwt_config(jwt_config())
            .build()
            .await
            .unwrap();

        assert!(
            app.state()
                .authenticator
                .authenticate(&axum::http::HeaderMap::new())
                .await
                .is_err(),
            "a request without a token must not be anybody"
        );

        // An anonymous caller must not be permitted anything.
        let anonymous = crate::auth::AuthzContext::new(
            crate::auth::Principal::anonymous(),
            crate::auth::Resource::table("default", ["ns".to_string()], "t"),
            crate::auth::Action::Read,
        );
        assert!(
            !app.state().authorizer.permits(&anonymous).await,
            "an unauthenticated caller must be denied by policy"
        );
    }

    /// The same hole, reached through a host's own authenticator rather than
    /// through OIDC: it too left `authenticated` false and the authorizer open.
    #[tokio::test]
    async fn a_host_supplied_authenticator_also_engages_policy() {
        let app = App::builder()
            .with_warehouse_location(crate::utils::temp_path())
            .with_authenticator(Arc::new(crate::auth::DenyAllAuthenticator))
            .build()
            .await
            .unwrap();

        let anonymous = crate::auth::AuthzContext::new(
            crate::auth::Principal::anonymous(),
            crate::auth::Resource::table("default", ["ns".to_string()], "t"),
            crate::auth::Action::Read,
        );
        assert!(!app.state().authorizer.permits(&anonymous).await);
    }

    /// A configuration error is reported, not panicked on: a `Result` builder
    /// has no business aborting the process over a value an operator typed.
    #[tokio::test]
    async fn unbuildable_oidc_configuration_is_an_error_not_a_panic() {
        let err = App::builder()
            .with_warehouse_location(crate::utils::temp_path())
            .with_jwt_config(crate::auth::JwtConfig {
                audiences: Vec::new(), // required
                ..jwt_config()
            })
            .build()
            .await
            .err()
            .expect("an unbuildable authenticator must not silently vanish");

        assert!(
            err.to_string().contains("OIDC/JWT"),
            "the message must name what failed to attach: {err}"
        );
    }

    async fn may_read(app: &App) -> bool {
        let anonymous = crate::auth::AuthzContext::new(
            crate::auth::Principal::anonymous(),
            crate::auth::Resource::table("default", ["ns".to_string()], "t"),
            crate::auth::Action::Read,
        );
        app.state().authorizer.permits(&anonymous).await
    }

    /// Forgetting to configure authentication must not open the catalog. It
    /// did: a build with nothing configured allowed everybody everything.
    #[tokio::test]
    async fn nothing_configured_permits_nothing() {
        let app = App::builder().build().await.unwrap();
        assert!(!may_read(&app).await);
    }

    #[tokio::test]
    async fn open_access_permits_everything_and_has_to_be_asked_for() {
        let app = App::builder().with_open_access().build().await.unwrap();
        assert!(may_read(&app).await);
    }

    /// Either the policies or the open door was not meant.
    #[tokio::test]
    async fn open_access_is_refused_beside_anything_it_would_ignore() {
        let (key, _) = crate::auth::ApiKeyBuilder::new("ci", "acme").build();
        for (builder, named) in [
            (App::builder().with_policies(""), "with_policies"),
            (App::builder().with_api_keys([key]), "with_api_keys"),
            (
                App::builder().with_jwt_config(jwt_config()),
                "with_jwt_config",
            ),
        ] {
            let refused = builder.with_open_access().build().await.err().unwrap();
            assert!(refused.to_string().contains(named), "{refused}");
        }
    }

    /// Configuring keys is all it takes for one to be accepted.
    #[tokio::test]
    async fn a_configured_api_key_is_accepted() {
        let (key, secret) = crate::auth::ApiKeyBuilder::new("ci", "acme").build();
        let app = App::builder().with_api_keys([key]).build().await.unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-api-key", secret.parse().unwrap());
        let principal = app
            .state()
            .authenticator
            .authenticate(&headers)
            .await
            .unwrap();
        assert_eq!(principal.tenant_id(), "acme");
        assert!(
            app.state()
                .authenticator
                .authenticate(&axum::http::HeaderMap::new())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn security_headers_are_set() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let app = App::builder()
            .with_warehouse_location(crate::utils::temp_path())
            .build()
            .await
            .unwrap();

        let response = app
            .into_router()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let headers = response.headers();
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            headers.get("content-security-policy").unwrap(),
            "default-src 'none'; frame-ancestors 'none'"
        );
    }
}

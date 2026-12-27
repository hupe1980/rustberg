//! Authorization behaviour at the HTTP boundary.
//!
//! The Cedar unit tests in `src/auth/cedar.rs` prove that policies *evaluate*
//! correctly. These prove that the server *acts* on the result: that a listing
//! shows only what a caller may see, that a denial does not reveal whether a
//! resource exists, and that a table under row or column policy is not handed a
//! storage credential.
//!
//! Each test names the failure it prevents.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use rustberg::App;
use rustberg::auth::{ApiKey, ApiKeyBuilder};
use tower::ServiceExt;

/// Builds an app with the given Cedar policies and API keys.
async fn app_with(policies: &str, keys: Vec<ApiKey>) -> App {
    App::builder()
        .with_warehouse_location("memory://test")
        .with_default_tenant_id("acme")
        .with_policies(policies)
        .with_api_keys(keys)
        .build()
        .await
        .expect("build app")
}

/// Creates a key with the given roles, returning it and its plaintext secret.
fn key(name: &str, tenant: &str, roles: &[&str]) -> (ApiKey, String) {
    // The secret is zeroizing; tests keep a plain copy for the request header.
    let mut builder = ApiKeyBuilder::new(name, tenant);
    for role in roles {
        builder = builder.with_role(*role);
    }
    let (api_key, secret) = builder.build();
    (api_key, secret.to_string())
}

async fn request(
    app: &App,
    method: Method,
    uri: &str,
    api_key: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, String) {
    let router = app.clone().into_router();
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-API-Key", api_key);

    let request = match body {
        Some(json) => {
            builder = builder.header("Content-Type", "application/json");
            builder
                .body(Body::from(serde_json::to_vec(&json).unwrap()))
                .unwrap()
        }
        None => builder.body(Body::empty()).unwrap(),
    };

    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

/// Creates a namespace and a table in it, as an admin.
async fn seed(app: &App, admin: &str, namespace: &str, tables: &[&str]) {
    let (status, body) = request(
        app,
        Method::POST,
        "/v1/namespaces",
        admin,
        Some(serde_json::json!({ "namespace": [namespace] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "seed namespace failed: {body}");

    for table in tables {
        let (status, body) = request(
            app,
            Method::POST,
            &format!("/v1/namespaces/{namespace}/tables"),
            admin,
            Some(serde_json::json!({
                "name": table,
                "schema": { "type": "struct", "fields": [] }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed table failed: {body}");
    }
}

// ============================================================================
// Existence must not leak through the status code
// ============================================================================

/// Resolving which tenant owns a namespace necessarily happens before the policy
/// decision, so a naive implementation answers `404` for a namespace that does
/// not exist and `403` for one that exists but belongs to someone else. That
/// difference lets any authenticated caller enumerate every other tenant's
/// namespaces by reading status codes.
#[tokio::test]
async fn a_forbidden_namespace_is_indistinguishable_from_a_missing_one() {
    // `acme` may do anything in its own tenant; `other` has a grant only in its.
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (outsider_key, outsider_secret) = key("outsider", "other", &["admin"]);
    let app = app_with(policies, vec![admin_key, outsider_key]).await;

    seed(&app, &admin_secret, "secret_ns", &["secret_table"]).await;

    // Exists, owned by `acme`, and `other` has no grant on it.
    let (existing, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/secret_ns",
        &outsider_secret,
        None,
    )
    .await;

    // Does not exist at all.
    let (missing, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/no_such_ns",
        &outsider_secret,
        None,
    )
    .await;

    assert_eq!(
        existing,
        StatusCode::NOT_FOUND,
        "a namespace the caller cannot see must be reported as missing"
    );
    assert_eq!(missing, StatusCode::NOT_FOUND);
    assert_eq!(
        existing, missing,
        "the status code is an oracle for enumerating other tenants' namespaces"
    );
}

/// The same guarantee for a table, which is where an attacker would actually look:
/// namespace names are often guessable, table names less so.
#[tokio::test]
async fn a_forbidden_table_is_indistinguishable_from_a_missing_one() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (outsider_key, outsider_secret) = key("outsider", "other", &["admin"]);
    let app = app_with(policies, vec![admin_key, outsider_key]).await;

    seed(&app, &admin_secret, "shared_ns", &["real_table"]).await;

    let (real, real_body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/shared_ns/tables/real_table",
        &outsider_secret,
        None,
    )
    .await;
    let (fake, fake_body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/shared_ns/tables/imaginary_table",
        &outsider_secret,
        None,
    )
    .await;
    let (absent, absent_body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/no_such_ns/tables/real_table",
        &outsider_secret,
        None,
    )
    .await;

    assert_eq!(real, StatusCode::NOT_FOUND, "body: {real_body}");
    assert_eq!(fake, StatusCode::NOT_FOUND);
    assert_eq!(absent, StatusCode::NOT_FOUND);

    // The error type must match too — a client branches on it, and a differing
    // type reopens the oracle one level down — and a namespace that does not
    // exist at all answers the same way.
    for body in [&real_body, &fake_body, &absent_body] {
        assert!(body.contains("NoSuchTableException"), "body: {body}");
    }
}

/// Creating a table in a namespace that does not exist is told so, as the
/// spec's clients expect — and creating in a namespace the caller cannot see
/// answers identically, so the namespace's existence is not revealed.
#[tokio::test]
async fn creating_in_a_missing_or_hidden_namespace_is_no_such_namespace() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (outsider_key, outsider_secret) = key("outsider", "other", &["admin"]);
    let app = app_with(policies, vec![admin_key, outsider_key]).await;
    seed(&app, &admin_secret, "shared_ns", &["real_table"]).await;

    let create = |ns: &'static str| {
        let app = app.clone();
        let secret = outsider_secret.clone();
        async move {
            request(
                &app,
                Method::POST,
                &format!("/v1/namespaces/{ns}/tables"),
                &secret,
                Some(serde_json::json!({
                    "name": "t",
                    "schema": { "type": "struct", "fields": [
                        { "id": 1, "name": "id", "required": true, "type": "long" }
                    ]}
                })),
            )
            .await
        }
    };
    let (hidden, hidden_body) = create("shared_ns").await;
    let (missing, missing_body) = create("no_such_ns").await;
    assert_eq!(hidden, StatusCode::NOT_FOUND, "{hidden_body}");
    assert_eq!(missing, StatusCode::NOT_FOUND, "{missing_body}");
    for body in [&hidden_body, &missing_body] {
        assert!(body.contains("NoSuchNamespaceException"), "body: {body}");
    }
}

/// A caller that *can* see a resource but lacks the specific action still gets
/// `403`, because that reveals only what it already knew. Collapsing everything
/// to `404` would make legitimate permission errors undiagnosable.
#[tokio::test]
async fn a_visible_resource_with_a_missing_grant_is_forbidden_not_missing() {
    // The reader may read, and nothing else.
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        permit(
          principal in Rustberg::Group::"reader",
          action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
          resource
        ) when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (reader_key, reader_secret) = key("reader", "acme", &["reader"]);
    let app = app_with(policies, vec![admin_key, reader_key]).await;

    seed(&app, &admin_secret, "ns", &["t"]).await;

    // Readable.
    let (status, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/t",
        &reader_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Not droppable — and the caller can see it, so say so plainly.
    let (status, body) = request(
        &app,
        Method::DELETE,
        "/v1/namespaces/ns/tables/t",
        &reader_secret,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a visible resource must give a diagnosable error: {body}"
    );
}

// ============================================================================
// Listings filter
// ============================================================================

/// `List` on a namespace permits *asking*; each table is then checked on its own.
#[tokio::test]
async fn listing_tables_omits_those_the_caller_cannot_read() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        permit(
          principal in Rustberg::Group::"analyst",
          action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
          resource
        ) when { resource.tenant == principal.tenant };
        forbid(
          principal in Rustberg::Group::"analyst",
          action,
          resource == Rustberg::Table::"acme\u{1F}ns\u{1F}restricted"
        );
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (analyst_key, analyst_secret) = key("analyst", "acme", &["analyst"]);
    let app = app_with(policies, vec![admin_key, analyst_key]).await;

    seed(&app, &admin_secret, "ns", &["public", "restricted"]).await;

    // The admin sees both.
    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("public"), "body: {body}");
    assert!(body.contains("restricted"), "admin body: {body}");

    // The analyst sees only what it may read.
    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables",
        &analyst_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("public"), "body: {body}");
    assert!(
        !body.contains("restricted"),
        "a forbidden table must not appear in the listing: {body}"
    );
}

/// Namespace listing filters through policy, not through a tenant-string
/// comparison. The comparison was hardcoded, so a principal whose grant covered
/// one namespace was shown every namespace in its tenant.
#[tokio::test]
async fn listing_namespaces_honours_a_narrower_grant() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        // The analyst may enumerate the catalog, but may only read one namespace.
        permit(
          principal in Rustberg::Group::"analyst",
          action == Rustberg::Action::"List",
          resource == Rustberg::Tenant::"acme"
        );
        permit(
          principal in Rustberg::Group::"analyst",
          action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
          resource in Rustberg::Namespace::"acme\u{1F}visible"
        );
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (analyst_key, analyst_secret) = key("analyst", "acme", &["analyst"]);
    let app = app_with(policies, vec![admin_key, analyst_key]).await;

    seed(&app, &admin_secret, "visible", &[]).await;
    seed(&app, &admin_secret, "hidden", &[]).await;

    let (status, body) = request(&app, Method::GET, "/v1/namespaces", &analyst_secret, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("visible"), "body: {body}");
    assert!(
        !body.contains("hidden"),
        "a namespace outside the grant must not be listed: {body}"
    );

    // The admin, whose grant is tenant-wide, still sees both.
    let (_, body) = request(&app, Method::GET, "/v1/namespaces", &admin_secret, None).await;
    assert!(
        body.contains("visible") && body.contains("hidden"),
        "{body}"
    );
}

// ============================================================================
// Obligations withhold credentials
// ============================================================================

/// A credential is prefix-shaped and cannot express a row filter, so the only
/// honest response is to withhold it — computing the filter and then vending
/// anyway serves the table in full while the operator believes rows are
/// filtered. Asserted through the dedicated credentials
/// endpoint, where withholding is visible as a status rather than an absent field.
#[tokio::test]
async fn a_row_filtered_table_is_refused_credentials() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
        permit(
          principal in Rustberg::Group::"eu-analyst",
          action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
          resource
        ) when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (analyst_key, analyst_secret) = key("analyst", "acme", &["eu-analyst"]);
    let app = app_with(policies, vec![admin_key, analyst_key]).await;

    seed(&app, &admin_secret, "ns", &["events"]).await;

    // Reading the metadata is permitted — the filter restricts data, not metadata.
    let (status, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events",
        &analyst_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events/credentials",
        &analyst_secret,
        None,
    )
    .await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a row-filtered table must not be handed a credential: {body}"
    );
    assert!(
        body.contains("row filter"),
        "the refusal must say why: {body}"
    );
    // The filter expression itself must not come back: it embeds the values it
    // compares against.
    assert!(!body.contains("region"), "filter expression leaked: {body}");
    assert!(!body.contains("'EU'"), "filter value leaked: {body}");
}

/// A column mask is equally unenforceable by a credential: the masked bytes are in
/// the Parquet the engine would download.
#[tokio::test]
async fn a_column_masked_table_is_refused_credentials() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        @column_mask("ssn")
        permit(
          principal in Rustberg::Group::"limited",
          action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
          resource
        ) when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (limited_key, limited_secret) = key("limited", "acme", &["limited"]);
    let app = app_with(policies, vec![admin_key, limited_key]).await;

    seed(&app, &admin_secret, "ns", &["people"]).await;

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/people/credentials",
        &limited_secret,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    // Column *names* are safe to report, and are what an operator needs to see.
    assert!(body.contains("ssn"), "body: {body}");
}

/// An unrestricted grant is unaffected: the common path must not regress into
/// refusing credentials for every table.
#[tokio::test]
async fn an_unrestricted_grant_is_not_refused_credentials() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    seed(&app, &admin_secret, "ns", &["events"]).await;

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events/credentials",
        &admin_secret,
        None,
    )
    .await;

    // No credential provider is configured in this test, so vending is
    // unavailable — but it must fail as "not supported", never as a policy
    // refusal. Confusing the two sends an operator hunting the wrong problem.
    assert_eq!(
        status,
        StatusCode::NOT_IMPLEMENTED,
        "an unrestricted grant must not be refused on policy grounds: {body}"
    );
    assert!(!body.contains("row filter"), "body: {body}");
}

// ============================================================================
// What authentication covers
// ============================================================================

/// Health and readiness must answer without a credential.
///
/// Authentication is on by default, and the Helm chart probes `/health` and
/// `/ready` with no credentials — so layering auth onto the whole router makes
/// every pod fail its liveness probe and restart-loop.
#[tokio::test]
async fn probes_and_metrics_do_not_require_a_credential() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, _secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    for path in ["/health", "/ready", "/metrics"] {
        let router = app.clone().into_router();
        let response = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_ne!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{path} must not require authentication: a probe cannot hold a credential"
        );
    }
}

/// The corollary: removing auth from the probes must not have removed it from the
/// catalog. Asserted for one endpoint per protected group.
#[tokio::test]
async fn catalog_endpoints_still_require_a_credential() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, _secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    for path in ["/v1/config", "/v1/namespaces", "/auth/context"] {
        let router = app.clone().into_router();
        let response = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{path} must require authentication"
        );
    }
}

/// `loadTable` must not carry credentials for a restricted table either — the
/// refusal cannot be limited to the endpoint that exists to hand them out.
#[tokio::test]
async fn load_table_omits_credentials_for_a_restricted_table() {
    let policies = r#"
        @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    seed(&app, &admin_secret, "ns", &["events"]).await;

    let router = app.clone().into_router();
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/namespaces/ns/tables/events")
                .header("X-API-Key", &admin_secret)
                .header("X-Iceberg-Access-Delegation", "vended-credentials")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert!(
        body.get("storage-credentials").is_none(),
        "a restricted table must not carry credentials: {body}"
    );
}

/// The other half of the same response, and the reason the first half is not the
/// whole story. Withholding a credential is enforcement against anything reading
/// *through* this catalog; it does nothing about an engine holding its own
/// storage credentials. `read-restrictions` is what reaches that engine, and it
/// must be present on exactly the table the credential was withheld from.
#[tokio::test]
async fn a_restricted_table_publishes_read_restrictions() {
    let policies = r#"
        @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
        @column_mask("ssn")
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    let (status, _) = request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &admin_secret,
        Some(serde_json::json!({ "namespace": ["ns"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A table that actually has the columns the policy names.
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/ns/tables",
        &admin_secret,
        Some(serde_json::json!({
            "name": "people",
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "region", "required": false, "type": "string" },
                { "id": 2, "name": "ssn", "required": false, "type": "string" }
            ]}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "seed failed: {body}");

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/people",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");

    let restrictions = body
        .get("read-restrictions")
        .unwrap_or_else(|| panic!("a restricted table must publish them: {body}"));

    // The row filter is rewritten to a field id, which is what keeps it valid
    // across a rename — and what the specification requires here.
    let filter = &restrictions["required-row-filter"];
    assert_eq!(filter["type"], "eq", "{restrictions}");
    assert_eq!(filter["left"]["type"], "reference", "{restrictions}");
    assert!(
        filter["left"]["id"].is_i64(),
        "the filter must reference a field id, got {restrictions}"
    );
    assert_eq!(filter["right"]["value"], "EU", "{restrictions}");

    // The mask becomes a projection addressed by field id. `ssn` is optional
    // here, so `replace-with-null` is legal; a required column could not use it.
    let projections = restrictions["required-column-projections"]
        .as_array()
        .unwrap_or_else(|| panic!("projections must be an array: {restrictions}"));
    assert_eq!(projections.len(), 1, "{restrictions}");
    assert_eq!(projections[0]["action"], "replace-with-null");
    assert!(projections[0]["field-id"].is_i64(), "{restrictions}");

    // And none of this relaxes what is withheld.
    assert!(
        body.get("storage-credentials").is_none(),
        "publishing a restriction must never hand over a credential: {body}"
    );
}

/// A `variant` column is a leaf like any other: it carries one field id and no
/// nested ones, and a mask over it follows the same nullable/required rule. The
/// specification defines its fixed value as an empty variant object, so
/// `mask-to-fixed-value` is legal for the required one.
#[tokio::test]
async fn a_variant_column_is_served_and_masked() {
    let policies = r#"
        @column_mask("payload,envelope")
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    let (status, _) = request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &admin_secret,
        Some(serde_json::json!({ "namespace": ["ns"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/ns/tables",
        &admin_secret,
        Some(serde_json::json!({
            "name": "events",
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" },
                { "id": 2, "name": "payload", "required": false, "type": "variant" },
                { "id": 3, "name": "envelope", "required": true, "type": "variant" }
            ]},
            "properties": { "format-version": "3" }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a variant table must be creatable: {body}"
    );

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");

    let projections = body["read-restrictions"]["required-column-projections"]
        .as_array()
        .unwrap_or_else(|| panic!("both masks must be published: {body}"))
        .iter()
        .map(|p| {
            (
                p["field-id"].as_i64().unwrap(),
                p["action"].as_str().unwrap(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        projections,
        [(2, "replace-with-null"), (3, "mask-to-fixed-value")].into(),
        "{body}"
    );
}

/// The lever that makes the restriction enforceable rather than advisory. The
/// spec defines `scan-planning-mode: server` as *"Clients MUST use server-side
/// scan planning"*, so a conforming client never reads a manifest for this table
/// — which is what stops it seeing the files the filter excluded.
#[tokio::test]
async fn a_restricted_table_requires_server_side_planning() {
    let policies = r#"
        @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;
    seed(&app, &admin_secret, "ns", &["events"]).await;

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");

    assert_eq!(
        body["config"]["scan-planning-mode"], "server",
        "a restricted table must pin the client to the planner: {body}"
    );
}

/// And an unrestricted one must not, because forcing server-side planning on a
/// table that needs none narrows which engines can read it for nothing in
/// return.
#[tokio::test]
async fn an_unrestricted_table_does_not_require_server_side_planning() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;
    seed(&app, &admin_secret, "ns", &["events"]).await;

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
    assert!(
        body["config"].get("scan-planning-mode").is_none(),
        "an unrestricted table plans however the client prefers: {body}"
    );
}

/// An unrestricted table must not carry the field at all. A response that always
/// includes it teaches clients to read an empty object as "no restrictions",
/// which is a different claim from "this catalog does not restrict".
#[tokio::test]
async fn an_unrestricted_table_publishes_no_read_restrictions() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;
    seed(&app, &admin_secret, "ns", &["events"]).await;

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
    assert!(
        body.get("read-restrictions").is_none(),
        "an unrestricted table publishes nothing: {body}"
    );
}

/// A broad permit's filter reaches tables that do not have the column it names.
/// That must not break the load — it is the ordinary way to write a tenant-wide
/// policy — and it must not silently publish *no* restriction either, which
/// would tell a conforming reader the table is unrestricted. It denies instead.
#[tokio::test]
async fn a_filter_that_does_not_fit_a_table_denies_every_row() {
    let policies = r#"
        @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    // `seed` creates tables with an empty schema, so `region` is absent.
    seed(&app, &admin_secret, "ns", &["events"]).await;

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/ns/tables/events",
        &admin_secret,
        None,
    )
    .await;

    assert_eq!(status, StatusCode::OK, "the load must still work: {body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
    assert_eq!(
        body["read-restrictions"]["required-row-filter"],
        serde_json::Value::Bool(false),
        "a filter this table cannot carry denies every row: {body}"
    );
}

// ============================================================================
// Paging
// ============================================================================

/// Paging must walk the whole listing exactly once: every table seen, none seen
/// twice, and the walk must terminate.
///
/// This is the property the previous implementation could not offer. It
/// materialised every row on every request and sliced, so the page token was a
/// position in a filtered view rather than a backend cursor — and filtering after
/// slicing could return an empty page while matches remained further on.
#[tokio::test]
async fn paging_visits_every_table_exactly_once() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    let names: Vec<String> = (0..25).map(|i| format!("t{i:03}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    seed(&app, &admin, "ns", &refs).await;

    let mut seen: Vec<String> = Vec::new();
    let mut token: Option<String> = None;
    let mut requests = 0;

    loop {
        requests += 1;
        assert!(requests < 50, "paging failed to terminate");

        let uri = match &token {
            Some(t) => format!("/v1/namespaces/ns/tables?pageSize=4&pageToken={t}"),
            None => "/v1/namespaces/ns/tables?pageSize=4&pageToken=".to_string(),
        };
        let (status, body) = request(&app, Method::GET, &uri, &admin, None).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");

        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let page: Vec<String> = json["identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["name"].as_str().unwrap().to_string())
            .collect();

        assert!(
            page.len() <= 4,
            "page exceeded the requested size: {page:?}"
        );
        seen.extend(page);

        match json["next-page-token"].as_str() {
            Some(t) => token = Some(t.to_string()),
            None => break,
        }
    }

    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();

    assert_eq!(
        seen.len(),
        unique.len(),
        "a table was returned twice: {seen:?}"
    );
    assert_eq!(unique, names, "paging did not cover the listing exactly");
    assert!(
        requests > 1,
        "the test must actually exercise more than one page"
    );
}

/// Paging and filtering together: the caller may read only some tables, and must
/// still receive all of those and none of the others, across page boundaries.
///
/// The dangerous case is a backend page whose rows are *entirely* hidden. Slicing
/// first and filtering after would return an empty page, which clients treat as
/// the end of the list — silently truncating the result. Here the hidden tables
/// form one contiguous run of 20, far wider than the 2-row page size, so at least
/// one page must be filled entirely from beyond the run.
#[tokio::test]
async fn paging_across_hidden_tables_loses_nothing() {
    let all: Vec<String> = (0..24).map(|i| format!("t{i:02}")).collect();
    let visible = |name: &str| name[1..].parse::<usize>().unwrap() < 4;

    let mut policy = String::from(
        r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        permit(
          principal in Rustberg::Group::"partial",
          action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
          resource
        ) when { resource.tenant == principal.tenant };
    "#,
    );
    // Cedar cannot express "names beginning with t0", so each hidden table is
    // forbidden by name. Explicit, and exactly what a real deployment would write.
    for name in all.iter().filter(|n| !visible(n)) {
        policy.push_str(&format!(
            "forbid(principal in Rustberg::Group::\"partial\", action, \
             resource == Rustberg::Table::\"acme\\u{{1F}}ns\\u{{1F}}{name}\");\n"
        ));
    }

    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (partial_key, partial) = key("partial", "acme", &["partial"]);
    let app = app_with(&policy, vec![admin_key, partial_key]).await;

    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    seed(&app, &admin, "ns", &refs).await;

    let mut seen: Vec<String> = Vec::new();
    let mut token: Option<String> = None;
    let mut requests = 0;

    loop {
        requests += 1;
        assert!(requests < 60, "paging failed to terminate");

        let uri = match &token {
            Some(t) => format!("/v1/namespaces/ns/tables?pageSize=2&pageToken={t}"),
            None => "/v1/namespaces/ns/tables?pageSize=2&pageToken=".to_string(),
        };
        let (status, body) = request(&app, Method::GET, &uri, &partial, None).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");

        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        for id in json["identifiers"].as_array().unwrap() {
            seen.push(id["name"].as_str().unwrap().to_string());
        }

        match json["next-page-token"].as_str() {
            Some(t) => token = Some(t.to_string()),
            None => break,
        }
    }

    let expected: Vec<String> = all.iter().filter(|n| visible(n)).cloned().collect();

    seen.sort();
    assert_eq!(
        seen, expected,
        "filtering across page boundaries lost or leaked rows"
    );
}

// ============================================================================
// Idempotency
// ============================================================================

/// An `Idempotency-Key` is chosen by the client, so two principals routinely pick
/// the same value. A cache entry must belong to one principal.
///
/// Keying only on method and path — as this once did — made the header a
/// cross-tenant read primitive: send another tenant's key to the same path and
/// receive their cached response, which for `createTable` carries the full table
/// metadata.
#[tokio::test]
async fn an_idempotency_key_is_scoped_to_one_principal() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (a_key, alice) = key("alice", "acme", &["admin"]);
    let (b_key, bob) = key("bob", "other", &["admin"]);
    let app = app_with(policies, vec![a_key, b_key]).await;

    let shared_key = "01895c3e-8844-7fff-a5cb-7a583a3e51fe";

    // Alice creates a namespace using the shared idempotency key.
    let router = app.clone().into_router();
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/namespaces")
                .header("X-API-Key", &alice)
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", shared_key)
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "namespace": ["alice_private"],
                        "properties": {"secret": "alice-only"}
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Bob sends the *same* key to the same path. He must not receive Alice's
    // response — he must get his own operation carried out.
    let router = app.clone().into_router();
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/namespaces")
                .header("X-API-Key", &bob)
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", shared_key)
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({ "namespace": ["bob_own"] })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes).to_string();

    assert!(
        !body.contains("alice_private") && !body.contains("alice-only"),
        "Bob received Alice's cached response: {body}"
    );
    assert!(
        body.contains("bob_own"),
        "Bob's own request was not carried out: {body}"
    );
}

/// A replay must be authorized like any other request. A cache hit answers
/// without touching the catalog, so a lookup ahead of the policy check serves a
/// request that was never authorized — and keeps serving it after a grant is
/// revoked.
#[tokio::test]
async fn an_idempotent_replay_is_still_authorized() {
    // The writer may create; the reader may not.
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        permit(
          principal in Rustberg::Group::"reader",
          action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
          resource
        ) when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (reader_key, reader) = key("reader", "acme", &["reader"]);
    let app = app_with(policies, vec![admin_key, reader_key]).await;

    seed(&app, &admin, "ns", &[]).await;

    let idem = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let create = || {
        serde_json::json!({
            "name": "t",
            "schema": { "type": "struct", "fields": [] }
        })
    };

    // The admin creates a table with an idempotency key.
    let router = app.clone().into_router();
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/namespaces/ns/tables")
                .header("X-API-Key", &admin)
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", idem)
                .body(Body::from(serde_json::to_vec(&create()).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // The reader replays it. Even with the very same key, this must be refused —
    // the reader has no Create grant.
    let router = app.clone().into_router();
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/namespaces/ns/tables")
                .header("X-API-Key", &reader)
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", idem)
                .body(Body::from(serde_json::to_vec(&create()).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_ne!(
        response.status(),
        StatusCode::OK,
        "an unauthorized replay was served from cache"
    );
}

/// The same principal replaying its own key gets the same answer — the point of
/// the header. Asserted so the fixes above cannot be "achieved" by disabling
/// idempotency altogether.
#[tokio::test]
async fn a_replay_by_the_same_principal_is_idempotent() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;
    seed(&app, &admin, "ns", &[]).await;

    let idem = "11111111-2222-3333-4444-555555555555";
    let send = |app: App, secret: String| async move {
        let router = app.into_router();
        let response = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/namespaces/ns/tables")
                    .header("X-API-Key", secret)
                    .header("Content-Type", "application/json")
                    .header("Idempotency-Key", idem)
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({
                            "name": "once",
                            "schema": { "type": "struct", "fields": [] }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).to_string())
    };

    let (first_status, _) = send(app.clone(), admin.clone()).await;
    assert_eq!(first_status, StatusCode::OK);

    // Without idempotency this second create would be a 409.
    let (second_status, second_body) = send(app.clone(), admin.clone()).await;
    assert_eq!(
        second_status,
        StatusCode::OK,
        "the replay was not served idempotently: {second_body}"
    );

    // And the table exists exactly once.
    let (_, body) = request(&app, Method::GET, "/v1/namespaces/ns/tables", &admin, None).await;
    assert_eq!(body.matches("\"once\"").count(), 1, "body: {body}");
}

// ============================================================================
// Advertised capabilities
// ============================================================================

/// Every endpoint `/v1/config` advertises must actually be routed.
///
/// Clients feature-detect from that list, so an entry the server does not serve
/// is a lie that surfaces as a mid-operation failure rather than a clean
/// "unsupported". This walks the advertised list and checks each path reaches a
/// handler.
///
/// A routed path answers with Rustberg's error envelope (`{"error": …}`) even
/// when the resource is absent; an unrouted one gets axum's bare 404 with no
/// body, and a wrong method gets 405. Both are failures here.
#[tokio::test]
async fn every_advertised_endpoint_is_actually_routed() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    // Read the advertised list from the running server rather than a copy.
    let (status, body) = request(&app, Method::GET, "/v1/config", &admin, None).await;
    assert_eq!(status, StatusCode::OK);
    let config: serde_json::Value = serde_json::from_str(&body).unwrap();
    let endpoints: Vec<String> = config["endpoints"]
        .as_array()
        .expect("endpoints")
        .iter()
        .map(|e| e.as_str().unwrap().to_string())
        .collect();

    assert!(endpoints.len() >= 20, "expected a full endpoint list");

    for endpoint in &endpoints {
        let (verb, path) = endpoint.split_once(' ').expect("`<VERB> <path>`");

        // Substitute concrete, non-existent names. The resource is absent, so a
        // routed handler answers 4xx with our envelope — which is what we check.
        let uri = path
            .replace("/{prefix}", "")
            .replace("{namespace}", "no_such_ns")
            .replace("{table}", "no_such_table")
            .replace("{view}", "no_such_view");

        let method = Method::from_bytes(verb.as_bytes()).expect("valid verb");
        let needs_body = matches!(verb, "POST");
        let (status, body) = request(
            &app,
            method,
            &uri,
            &admin,
            needs_body.then(|| serde_json::json!({})),
        )
        .await;

        assert_ne!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{endpoint} is advertised but {verb} is not routed"
        );

        // HEAD has no body by definition, so the envelope check cannot apply.
        if verb != "HEAD" {
            assert!(
                status.is_success() || body.contains("\"error\""),
                "{endpoint} is advertised but not routed (status {status}, body {body:?})"
            );
        }
    }
}

// ============================================================================
// The token endpoint Rustberg deliberately does not implement
// ============================================================================

/// `oauth/tokens` is marked *deprecated for removal* by the Iceberg REST spec,
/// which states plainly that implementing it is not recommended. Rustberg does
/// not issue tokens.
///
/// The route exists only to say so. A client configured with `credential=`
/// exchanges here before any catalog call, and an unrouted path answers
/// `401 Authentication required` — which sends the reader looking for a bad key
/// instead of a wrong property.
#[tokio::test]
async fn the_token_endpoint_explains_itself_without_a_credential() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, _secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    // No credential: a client asking for a token does not have one yet.
    let response = app
        .clone()
        .into_router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/oauth/tokens")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=client_credentials"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::NOT_IMPLEMENTED,
        "must answer, not demand the credential the caller is trying to obtain"
    );

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let message = body["error"]["message"].as_str().expect("error envelope");

    // The message has to name the fix, or it is just a nicer dead end.
    assert!(message.contains("token"), "{message}");
    assert!(message.contains("credential"), "{message}");
    assert_eq!(body["error"]["type"], "UnsupportedOperationException");
}

/// With OIDC configured, `/v1/config` tells clients where to authenticate. This
/// is the migration the spec recommends in place of the deprecated endpoint.
#[tokio::test]
async fn config_advertises_the_identity_providers_token_endpoint() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, secret) = key("admin", "acme", &["admin"]);
    let app = App::builder()
        .with_warehouse_location("memory://test")
        .with_default_tenant_id("acme")
        .with_policies(policies)
        .with_api_keys(vec![admin_key])
        .with_oauth2_server_uri("https://idp.example.com/oauth2/token")
        .build()
        .await
        .expect("build app");

    let (status, body) = request(&app, Method::GET, "/v1/config", &secret, None).await;
    assert_eq!(status, StatusCode::OK);

    let config: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        config["overrides"]["oauth2-server-uri"],
        "https://idp.example.com/oauth2/token"
    );
}

/// Without OIDC there is nowhere to point, so nothing is advertised. Sending an
/// empty or guessed value would send credentials to the wrong host.
#[tokio::test]
async fn config_advertises_no_token_endpoint_when_none_is_configured() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    let (_, body) = request(&app, Method::GET, "/v1/config", &secret, None).await;
    let config: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(config["overrides"].get("oauth2-server-uri").is_none());
}

// ── Namespace ownership is inherited, not asserted ──────────────────────

/// A tenant must not be able to plant a namespace inside another tenant's tree.
///
/// Authorizing a *nested* namespace against the caller's own tenant is right for
/// a root namespace and wrong here: the parent already has an owner. Otherwise a
/// principal in `other` creates `finance.secret` under `acme`'s `finance` —
/// invisible to `acme`, undeletable by `acme` (the parent is no longer empty),
/// and with no error naming why.
#[tokio::test]
async fn a_nested_namespace_cannot_be_planted_in_another_tenants_tree() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (acme_key, acme) = key("acme-admin", "acme", &["admin"]);
    let (other_key, other) = key("other-admin", "other", &["admin"]);
    let app = app_with(policies, vec![acme_key, other_key]).await;

    let (status, _) = request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &acme,
        Some(serde_json::json!({ "namespace": ["finance"] })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "acme creates its own root namespace"
    );

    // `other` cannot see `acme`'s namespace, so the parent is a 404 — the same
    // answer it gets for a namespace that does not exist, which is the point.
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &other,
        Some(serde_json::json!({ "namespace": ["finance", "secret"] })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another tenant's subtree must not accept a child: {body}"
    );

    // And nothing was created, so `acme` can still drop its namespace.
    let (status, body) = request(&app, Method::DELETE, "/v1/namespaces/finance", &acme, None).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the namespace is still empty: {body}"
    );
}

/// The inherited owner is the parent's, not the creator's.
///
/// A principal permitted to create inside another tenant's subtree — which a
/// policy may legitimately grant — creates something that belongs to that
/// subtree. Otherwise the Cedar hierarchy is a fiction: ancestors are derived by
/// truncating an entity id that begins with the owning tenant, so a child owned
/// by `other` under a parent owned by `acme` would sit beneath a namespace that
/// does not exist.
#[tokio::test]
async fn a_nested_namespace_inherits_its_parents_tenant() {
    // `other` is granted create rights inside acme's tree, deliberately.
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
        permit(
          principal in Rustberg::Group::"acme-partner",
          action in [Rustberg::Action::"Read", Rustberg::Action::"Create"],
          resource in Rustberg::Tenant::"acme"
        );
    "#;
    let (acme_key, acme) = key("acme-admin", "acme", &["admin"]);
    let (partner_key, partner) = key("partner-admin", "other", &["acme-partner"]);
    let app = app_with(policies, vec![acme_key, partner_key]).await;

    request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &acme,
        Some(serde_json::json!({ "namespace": ["finance"] })),
    )
    .await;

    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &partner,
        Some(serde_json::json!({ "namespace": ["finance", "shared"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the grant permits this: {body}");

    // The namespace belongs to acme, so acme's admin can read it...
    let (status, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/finance%1Fshared",
        &acme,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the child was stamped with the parent's tenant"
    );

    // ...and the creator, whose only grant is the one above, still sees it
    // through that grant rather than through its own tenant.
    let (status, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/finance%1Fshared",
        &partner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// The same guarantee for the `parent` query parameter, which is the one that
/// reaches the store without naming a resource in the path.
///
/// `GET /v1/namespaces?parent=X` authorizes "may you enumerate your own
/// catalog" and then asks the backend for X's children. The backend answers
/// `NoSuchNamespace` for an X that does not exist and an empty page for one that
/// does — and every child of a foreign X is filtered out, so the *page* reveals
/// nothing while the *status code* separates "not there" from "not yours".
///
/// That is the enumeration oracle the path-based handlers close, reached through
/// a query parameter instead. It is worse than the path version, because a
/// caller can walk a whole tree with it: a `200` says the guess was a real
/// namespace, and its children can then be guessed the same way.
#[tokio::test]
async fn a_forbidden_parent_is_indistinguishable_from_a_missing_one() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let (outsider_key, outsider_secret) = key("outsider", "other", &["admin"]);
    let app = app_with(policies, vec![admin_key, outsider_key]).await;

    seed(&app, &admin_secret, "secret_ns", &[]).await;
    // A child, so a leak would hand over a name rather than only a status.
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &admin_secret,
        Some(serde_json::json!({ "namespace": ["secret_ns", "inner"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (existing, existing_body) = request(
        &app,
        Method::GET,
        "/v1/namespaces?parent=secret_ns",
        &outsider_secret,
        None,
    )
    .await;
    let (missing, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces?parent=no_such_ns",
        &outsider_secret,
        None,
    )
    .await;

    assert!(
        !existing_body.contains("inner"),
        "a child of a foreign namespace must never be listed: {existing_body}"
    );
    assert_eq!(
        existing, missing,
        "the status code for `?parent=` is an oracle for enumerating other \
         tenants' namespaces: existing={existing}, missing={missing}"
    );
    assert_eq!(existing, StatusCode::NOT_FOUND);
}

/// And the parameter still works for a parent the caller *can* see.
#[tokio::test]
async fn listing_a_parent_the_caller_owns_still_works() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;

    let (admin_key, admin_secret) = key("admin", "acme", &["admin"]);
    let app = app_with(policies, vec![admin_key]).await;

    seed(&app, &admin_secret, "mine", &[]).await;
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces",
        &admin_secret,
        Some(serde_json::json!({ "namespace": ["mine", "inner"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces?parent=mine",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("inner"), "{body}");
}

// ════════════════════════════════════════════════════════════════════════════
// The storage boundary is the policy boundary
// ════════════════════════════════════════════════════════════════════════════

/// A caller must not be able to reach a prefix its policy never mentioned by
/// pointing a table it *does* own at that prefix.
///
/// # The sequence this prevents
///
/// Every guarantee in this crate is written over the namespace tree: a policy
/// names `Namespace::"acme␟finance"`, and a caller either may reach what is
/// under it or may not. Storage access is written over a *path*: a vended
/// credential is scoped to the location the table declares.
///
/// Those are the same hierarchy only while a table's files stay where its name
/// puts them. Confine a location to the *warehouse* and they come apart in one
/// move:
///
/// 1. `alice` may write `public.mine` and cannot even see `finance.secret`.
/// 2. She commits `set-location` on her own table, naming `finance/secret`'s
///    prefix. Permitted caller, own table, location inside the warehouse.
/// 3. She loads her own table asking for `vended-credentials` and is handed a
///    correctly-scoped credential — for the other namespace's data.
///
/// Nothing there is a bug in the authorizer. Every step is permitted. The
/// location was simply not hers to choose, which is why the bound is the prefix
/// the table's own name puts it in.
#[tokio::test]
async fn a_caller_cannot_move_its_table_onto_a_namespace_it_cannot_see() {
    const POLICY: &str = r#"
        permit(principal in Rustberg::Group::"admin", action, resource);
        permit(
          principal in Rustberg::Group::"alice",
          action,
          resource in Rustberg::Namespace::"acme\u{1F}public"
        );
    "#;

    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (alice_key, alice) = key("alice", "acme", &["alice"]);
    let app = app_with(POLICY, vec![admin_key, alice_key]).await;

    seed(&app, &admin, "public", &[]).await;
    seed(&app, &admin, "finance", &["secret"]).await;

    let (status, body) = request(
        &app,
        Method::GET,
        "/v1/namespaces/finance/tables/secret",
        &admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let secret_location =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["metadata"]["location"]
            .as_str()
            .expect("a table names its location")
            .to_string();

    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/tables",
        &alice,
        Some(serde_json::json!({
            "name": "mine",
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" }
            ]}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The premise: she cannot see the other namespace's table at all.
    let (status, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/finance/tables/secret",
        &alice,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the premise of this test is that alice cannot reach finance"
    );

    // Route 1: move her own table onto it.
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/tables/mine",
        &alice,
        Some(serde_json::json!({
            "requirements": [],
            "updates": [{ "action": "set-location", "location": secret_location }]
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "set-location reached a prefix alice's policy never mentioned: {body}"
    );

    // Route 2: create a new table there outright.
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/tables",
        &alice,
        Some(serde_json::json!({
            "name": "copy",
            "location": secret_location,
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" }
            ]}
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "createTable claimed a prefix alice's policy never mentioned: {body}"
    );

    // Route 3: register the other table's metadata under a name of her own.
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/register",
        &alice,
        Some(serde_json::json!({
            "name": "registered",
            "metadata-location": format!("{secret_location}/metadata/v1.metadata.json")
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "registerTable named a prefix alice's policy never mentioned: {body}"
    );
}

/// A view carries the same hazard through the same three routes, and the view
/// handlers are a separate code path from the table ones.
#[tokio::test]
async fn a_view_cannot_claim_a_namespace_the_caller_cannot_see() {
    const POLICY: &str = r#"
        permit(principal in Rustberg::Group::"admin", action, resource);
        permit(
          principal in Rustberg::Group::"alice",
          action,
          resource in Rustberg::Namespace::"acme\u{1F}public"
        );
    "#;

    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (alice_key, alice) = key("alice", "acme", &["alice"]);
    let app = app_with(POLICY, vec![admin_key, alice_key]).await;

    seed(&app, &admin, "public", &[]).await;
    seed(&app, &admin, "finance", &[]).await;

    let elsewhere = "memory://test/finance/payroll";

    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/views",
        &alice,
        Some(serde_json::json!({
            "name": "v",
            "location": elsewhere,
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" }
            ]},
            "view-version": {
                "version-id": 1,
                "timestamp-ms": 1_700_000_000_000i64,
                "schema-id": 0,
                "summary": {},
                "default-namespace": ["public"],
                "representations": [
                    { "type": "sql", "sql": "SELECT 1", "dialect": "spark" }
                ]
            },
            "properties": {}
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "createView claimed another namespace's prefix: {body}"
    );

    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/register-view",
        &alice,
        Some(serde_json::json!({
            "name": "rv",
            "metadata-location": format!("{elsewhere}/metadata/v1.metadata.json")
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "registerView named another namespace's prefix: {body}"
    );
}

/// The escape hatch does what it says, and the test says what it costs.
///
/// `storage.location_scope = "warehouse"` exists so a deployment can adopt a
/// lake whose layout predates this catalog — `registerTable` there has to name
/// files that are not where a name would put them. This asserts both halves:
/// the loose scope accepts what the default refuses, and the reason the default
/// is the default is that a caller with one grant is then credentialed for the
/// whole warehouse.
#[tokio::test]
async fn the_loose_location_scope_accepts_what_the_default_refuses() {
    const POLICY: &str = r#"
        permit(principal in Rustberg::Group::"admin", action, resource);
        permit(
          principal in Rustberg::Group::"alice",
          action,
          resource in Rustberg::Namespace::"acme\u{1F}public"
        );
    "#;

    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (alice_key, alice) = key("alice", "acme", &["alice"]);

    let app = App::builder()
        .with_warehouse_location("memory://test")
        .with_default_tenant_id("acme")
        .with_location_scope(rustberg::location::LocationScope::Warehouse)
        .with_policies(POLICY)
        .with_api_keys(vec![admin_key, alice_key])
        .build()
        .await
        .expect("build app");

    seed(&app, &admin, "public", &[]).await;

    let create = |name: &str, location: &str| {
        serde_json::json!({
            "name": name,
            "location": location,
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" }
            ]}
        })
    };

    // Anywhere in the warehouse, including a namespace alice cannot see.
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/tables",
        &alice,
        Some(create("mine", "memory://test/finance/payroll")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the loose scope confines to the warehouse and nothing narrower: {body}"
    );

    // The warehouse is still a boundary; the loose scope is not "anywhere".
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/public/tables",
        &alice,
        Some(create("outside", "memory://someone-else/secrets")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "even the loose scope stops at the warehouse: {body}"
    );
    assert!(
        body.contains("outside this catalog's warehouse"),
        "the refusal names the boundary it did apply: {body}"
    );
}

/// A policy names an API key by the name it was configured under — the same principal on every restart and
/// every replica, which a per-boot identifier is not.
#[tokio::test]
async fn a_policy_names_an_api_key_by_its_name() {
    let (svc, svc_secret) = key("svc-etl", "acme", &[]);
    let app = app_with(
        r#"permit(
  principal == Rustberg::ApiKey::"svc-etl",
  action == Rustberg::Action::"List",
  resource
);"#,
        vec![svc],
    )
    .await;

    let (status, body) = request(&app, Method::GET, "/v1/namespaces", &svc_secret, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Rotation: two secrets configured under one name are one principal, so the rule naming it admits both while
/// the pipeline moves from the old to the new — no request is refused in between.
#[tokio::test]
async fn both_secrets_of_a_rotating_key_are_the_one_principal() {
    let (old, old_secret) = key("svc-etl", "acme", &[]);
    let (new, new_secret) = key("svc-etl", "acme", &[]);
    let app = app_with(
        r#"permit(principal == Rustberg::ApiKey::"svc-etl", action == Rustberg::Action::"List", resource);"#,
        vec![old, new],
    )
    .await;

    for secret in [&old_secret, &new_secret] {
        let (status, body) = request(&app, Method::GET, "/v1/namespaces", secret, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

// ============================================================================
// A listing and a load give one answer
// ============================================================================

/// Policy may read a table's labels as tags. A listing that decided without
/// them would hide a table the caller can load, and name one it cannot.
#[tokio::test]
async fn a_listing_names_exactly_the_tables_a_load_would_open() {
    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };

        permit(principal, action == Rustberg::Action::"List", resource)
          when { resource.tenant == principal.tenant };

        permit(principal in Rustberg::Group::"public",
               action == Rustberg::Action::"Read",
               resource is Rustberg::Table)
          when { resource.hasTag("tier") && resource.getTag("tier") == "public" };

        permit(principal in Rustberg::Group::"staff",
               action == Rustberg::Action::"Read",
               resource is Rustberg::Table)
          when { resource.tenant == principal.tenant };
        forbid(principal in Rustberg::Group::"staff",
               action == Rustberg::Action::"Read",
               resource is Rustberg::Table)
          when { resource.hasTag("tier") && resource.getTag("tier") == "secret" };
    "#;
    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (public_key, public) = key("visitor", "acme", &["public"]);
    let (staff_key, staff) = key("employee", "acme", &["staff"]);
    let app = app_with(policies, vec![admin_key, public_key, staff_key]).await;

    let tables = ["brochure", "minutes", "payroll"];
    seed(&app, &admin, "docs", &tables).await;
    for (table, tier) in [("brochure", "public"), ("payroll", "secret")] {
        let (status, body) = request(
            &app,
            Method::PUT,
            &format!("/management/v1/namespaces/docs/tables/{table}/labels"),
            &admin,
            Some(serde_json::json!({ "object-labels": { "tier": tier } })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    for (caller, expected) in [
        (&public, vec!["brochure"]),
        (&staff, vec!["brochure", "minutes"]),
    ] {
        let (status, body) = request(
            &app,
            Method::GET,
            "/v1/namespaces/docs/tables",
            caller,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
        let listed: Vec<&str> = listed["identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();

        let mut loadable = Vec::new();
        for table in tables {
            let uri = format!("/v1/namespaces/docs/tables/{table}");
            if request(&app, Method::GET, &uri, caller, None).await.0 == StatusCode::OK {
                loadable.push(table);
            }
        }
        assert_eq!(loadable, expected);
        assert_eq!(listed, loadable);
    }
}

/// Every mutation the server advertises, asked for by an authenticated caller no
/// policy names. Each is refused, and the catalog is as it was.
///
/// The list comes from `/v1/config`, so an endpoint added later fails here until
/// it is covered.
#[tokio::test]
async fn no_permit_means_no_effect_on_any_mutating_endpoint() {
    use serde_json::json;

    let policies = r#"
        permit(principal in Rustberg::Group::"admin", action, resource)
          when { resource.tenant == principal.tenant };
    "#;
    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (nobody_key, nobody) = key("nobody", "acme", &[]);
    let app = app_with(policies, vec![admin_key, nobody_key]).await;
    seed(&app, &admin, "ns", &["t"]).await;

    let view = json!({
        "name": "v",
        "schema": { "type": "struct", "fields": [] },
        "view-version": {
            "version-id": 1, "schema-id": 0, "timestamp-ms": 1, "summary": {},
            "default-namespace": ["ns"],
            "representations": [{ "type": "sql", "sql": "SELECT 1", "dialect": "spark" }]
        },
        "properties": {}
    });
    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/ns/views",
        &admin,
        Some(view.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (_, config) = request(&app, Method::GET, "/v1/config", &admin, None).await;
    let config: serde_json::Value = serde_json::from_str(&config).unwrap();
    let endpoints: Vec<String> = config["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap().to_string())
        // Planning changes nothing, and neither does reporting a metric.
        .filter(|e| !e.starts_with("GET") && !e.starts_with("HEAD"))
        .filter(|e| {
            !["/plan", "/plan/{plan-id}", "/tasks", "/metrics"]
                .iter()
                .any(|r| e.ends_with(r))
        })
        .collect();
    assert!(endpoints.len() >= 15, "{endpoints:?}");

    async fn snapshot(app: &App, admin: &str) -> Vec<String> {
        let mut seen = Vec::new();
        for uri in [
            "/v1/namespaces",
            "/v1/namespaces/ns",
            "/v1/namespaces/ns/tables",
            "/v1/namespaces/ns/views",
            "/v1/namespaces/ns/tables/t",
            "/v1/namespaces/ns/views/v",
        ] {
            seen.push(request(app, Method::GET, uri, admin, None).await.1);
        }
        seen
    }
    let before = snapshot(&app, &admin).await;

    let id = |name: &str| json!({ "namespace": ["ns"], "name": name });
    let set = json!([{ "action": "set-properties", "updates": { "a": "b" } }]);
    for endpoint in endpoints {
        let (method, path) = endpoint.split_once(' ').unwrap();
        let rest = path.strip_prefix("/v1/{prefix}").unwrap();
        let body = match (method, rest) {
            ("DELETE", _) | (_, "/namespaces/{namespace}/tables/{table}/unregister") => None,
            (_, "/namespaces") => Some(json!({ "namespace": ["planted"] })),
            (_, "/namespaces/{namespace}/properties") => Some(json!({ "updates": { "a": "b" } })),
            (_, "/namespaces/{namespace}/tables") => {
                Some(json!({ "name": "planted", "schema": { "type": "struct", "fields": [] } }))
            }
            (_, "/namespaces/{namespace}/tables/{table}")
            | (_, "/namespaces/{namespace}/views/{view}") => {
                Some(json!({ "requirements": [], "updates": set }))
            }
            (_, "/namespaces/{namespace}/register" | "/namespaces/{namespace}/register-view") => {
                Some(
                    json!({ "name": "planted", "metadata-location": "memory://test/ns/planted/metadata/v1.json" }),
                )
            }
            (_, "/tables/rename") => Some(json!({ "source": id("t"), "destination": id("moved") })),
            (_, "/views/rename") => Some(json!({ "source": id("v"), "destination": id("moved") })),
            (_, "/transactions/commit") => Some(json!({ "table-changes": [
                { "identifier": id("t"), "requirements": [], "updates": set }
            ] })),
            (_, "/namespaces/{namespace}/views") => {
                let mut planted = view.clone();
                planted["name"] = json!("planted");
                Some(planted)
            }
            _ => panic!("{endpoint} is not covered by this test"),
        };
        let uri = format!("/v1{rest}")
            .replace("{namespace}", "ns")
            .replace("{table}", "t")
            .replace("{view}", "v");
        let (status, answer) = request(&app, method.parse().unwrap(), &uri, &nobody, body).await;
        assert!(
            matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
            "{endpoint} answered {status}: {answer}"
        );
    }
    assert_eq!(snapshot(&app, &admin).await, before);
}

// ============================================================================
// A rename is not a way out of a policy
// ============================================================================

/// `writer` may create and update everywhere; `lab` is filtered for it and one
/// table of `lab` is masked by name. `steward` may also manage.
const RENAME_POLICIES: &str = r#"
    permit(principal in Rustberg::Group::"admin", action, resource)
      when { resource.tenant == principal.tenant };

    permit(
      principal in Rustberg::Group::"steward",
      action,
      resource
    ) when { resource.tenant == principal.tenant };

    permit(
      principal in Rustberg::Group::"writer",
      action in [Rustberg::Action::"Read", Rustberg::Action::"Create", Rustberg::Action::"Update"],
      resource
    ) when { resource.tenant == principal.tenant };

    forbid(
      principal in Rustberg::Group::"writer",
      action == Rustberg::Action::"Read",
      resource == Rustberg::Table::"acme\u{1F}lab\u{1F}secret"
    );
"#;

async fn rename(
    app: &App,
    key: &str,
    kind: &str,
    from: (&str, &str),
    to: (&str, &str),
) -> (StatusCode, String) {
    request(
        app,
        Method::POST,
        &format!("/v1/{kind}/rename"),
        key,
        Some(serde_json::json!({
            "source": { "namespace": [from.0], "name": from.1 },
            "destination": { "namespace": [to.0], "name": to.1 }
        })),
    )
    .await
}

/// Policy names a table by its path, so whoever moves a table chooses which
/// policies govern it. That is administering access, not writing data.
#[tokio::test]
async fn moving_out_of_a_namespace_needs_manage() {
    let (admin_key, admin) = key("admin", "acme", &["admin"]);
    let (writer_key, writer) = key("writer", "acme", &["writer"]);
    let (steward_key, steward) = key("steward", "acme", &["steward"]);
    let app = app_with(RENAME_POLICIES, vec![admin_key, writer_key, steward_key]).await;
    seed(&app, &admin, "lab", &["orders", "secret"]).await;
    seed(&app, &admin, "public", &[]).await;

    let (status, body) = request(
        &app,
        Method::POST,
        "/v1/namespaces/lab/views",
        &admin,
        Some(serde_json::json!({
            "name": "recent",
            "schema": { "type": "struct", "fields": [] },
            "view-version": {
                "version-id": 1, "timestamp-ms": 1_700_000_000_000_i64, "schema-id": 0,
                "summary": {}, "default-namespace": ["lab"],
                "representations": [{ "type": "sql", "sql": "select 1", "dialect": "spark" }]
            },
            "properties": {}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    for (kind, name) in [("tables", "orders"), ("views", "recent")] {
        let (status, body) = rename(&app, &writer, kind, ("lab", name), ("public", name)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}: {body}");
        assert!(body.contains("Manage"), "says what is missing: {body}");

        // Within the namespace the same policies apply, and it stays a write.
        let (status, body) = rename(&app, &writer, kind, ("lab", name), ("lab", "renamed")).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{kind}: {body}");
        let (status, body) =
            rename(&app, &steward, kind, ("lab", "renamed"), ("public", name)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{kind}: {body}");
    }

    // A policy may also name one table, and then a rename beside it is a way
    // out as well: this writer could read at the new name what it may not read
    // at this one.
    let (status, body) = rename(&app, &writer, "tables", ("lab", "secret"), ("lab", "open")).await;
    assert_ne!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = request(
        &app,
        Method::GET,
        "/v1/namespaces/lab/tables/open",
        &writer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

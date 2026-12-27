//! The in-process surface, and its equivalence to the HTTP one.
//!
//! `Session` exists so that a host embedding Rustberg does not have to drive
//! HTTP shapes to get an authorized catalog. The whole risk in that is drift: a
//! second surface that enforces *almost* what the first does is worse than no
//! second surface, because it looks correct and is exercised by nobody.
//!
//! So these tests are written as **equivalence** wherever an equivalence exists.
//! Each one drives the same operation, as the same principal, against the same
//! catalog, through both paths and asserts the outcomes agree. Testing the two
//! separately would pass even when they had diverged, which is exactly the
//! failure this file exists to catch.

use std::collections::HashMap;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use iceberg::{NamespaceIdent, TableCreation, TableIdent};
use rustberg::App;
use rustberg::auth::{ApiKey, ApiKeyBuilder, Principal, RequestContext};
use rustberg::catalog::{FilteredPage, PageRequest, TableCommit};
use rustberg::error::AppError;
use serde_json::json;
use tower::ServiceExt;

const TENANT: &str = "acme";

/// Policies giving `analysts` read and list under one namespace subtree only.
///
/// Deliberately narrower than the built-in roles: the interesting equivalences
/// are the *denials*, and a principal permitted everything proves nothing about
/// whether the two paths agree on refusing.
const POLICIES: &str = r#"
permit(principal in Rustberg::Group::"admin", action, resource)
  when { resource.tenant == principal.tenant };

permit(
  principal in Rustberg::Group::"analysts",
  action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
  resource in Rustberg::Namespace::"acme\u{1F}open"
);

permit(
  principal in Rustberg::Group::"analysts",
  action == Rustberg::Action::"List",
  resource == Rustberg::Tenant::"acme"
);

permit(principal in Rustberg::Group::"loaders", action, resource in Rustberg::Namespace::"acme\u{1F}open");
"#;

fn key(name: &str, roles: &[&str]) -> (ApiKey, String) {
    let mut builder = ApiKeyBuilder::new(name, TENANT);
    for role in roles {
        builder = builder.with_role(*role);
    }
    let (api_key, secret) = builder.build();
    (api_key, secret.to_string())
}

fn principal(id: &str, roles: &[&str]) -> Principal {
    Principal::embedded(id, TENANT)
        .with_roles(roles.iter().copied())
        .build()
}

fn ns(parts: &[&str]) -> NamespaceIdent {
    NamespaceIdent::from_vec(parts.iter().map(|s| s.to_string()).collect()).unwrap()
}

fn table(namespace: &[&str], name: &str) -> TableIdent {
    TableIdent::new(ns(namespace), name.to_string())
}

/// An app seeded with two namespaces: one an analyst may read, one it may not.
async fn seeded() -> (App, String, String) {
    let (admin_key, admin_secret) = key("admin", &["admin"]);
    let (analyst_key, analyst_secret) = key("analyst", &["analysts"]);

    let app = App::builder()
        .with_warehouse_location("memory://test")
        .with_default_tenant_id(TENANT)
        .with_policies(POLICIES)
        .with_api_keys(vec![admin_key, analyst_key])
        .build()
        .await
        .expect("build app");

    // Seeded through the API so each namespace carries a recorded owner; a
    // namespace with none is invisible to everybody and would make every
    // assertion below vacuously true.
    for name in ["open", "secret"] {
        let (status, body) = http(
            &app,
            Method::POST,
            "/v1/namespaces",
            &admin_secret,
            Some(json!({ "namespace": [name] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed {name}: {body}");
    }

    (app, admin_secret, analyst_secret)
}

async fn http(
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
            builder.body(Body::from(serde_json::to_vec(&json).unwrap()))
        }
        None => builder.body(Body::empty()),
    }
    .unwrap();

    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

// ────────────────────────────────────────────────────────────────────────────
// Equivalence
// ────────────────────────────────────────────────────────────────────────────

/// A namespace the caller may not see is `404` on both paths, not `403`.
///
/// This is the guarantee that costs the most to lose and is the easiest to lose
/// quietly: if the in-process path reported "forbidden" where HTTP reports "no
/// such namespace", a host built on it would leak the existence of every other
/// tenant's namespaces while every HTTP test kept passing.
#[tokio::test]
async fn an_invisible_namespace_is_not_found_on_both_paths() {
    let (app, _admin, analyst) = seeded().await;

    let (status, _) = http(&app, Method::GET, "/v1/namespaces/secret", &analyst, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "HTTP hides it");

    let session = app.as_principal(principal("analyst", &["analysts"]));
    let err = session
        .get_namespace(&ns(&["secret"]))
        .await
        .expect_err("in-process must hide it too");

    assert!(
        matches!(err, AppError::NoSuchNamespace(_)),
        "must not be Forbidden — that would confirm the namespace exists: {err:?}"
    );
    assert_eq!(
        err.status_code(),
        StatusCode::NOT_FOUND,
        "the two paths must agree on the status"
    );
}

/// A namespace the caller may see resolves identically on both paths.
#[tokio::test]
async fn a_visible_namespace_loads_on_both_paths() {
    let (app, _admin, analyst) = seeded().await;

    let (status, body) = http(&app, Method::GET, "/v1/namespaces/open", &analyst, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let session = app.as_principal(principal("analyst", &["analysts"]));
    let loaded = session
        .get_namespace(&ns(&["open"]))
        .await
        .expect("in-process must load it too");

    assert_eq!(loaded.name(), &ns(&["open"]));
}

/// Listing filters to the same set through both paths.
///
/// The analyst may `List` the catalog root but may only `Read` `open`, so
/// exactly one of the two namespaces is visible. A path that filtered on the
/// wrong action, or forgot to filter, would show both.
#[tokio::test]
async fn listing_filters_to_the_same_set_on_both_paths() {
    let (app, _admin, analyst) = seeded().await;

    let (status, body) = http(&app, Method::GET, "/v1/namespaces", &analyst, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mut over_http: Vec<String> = parsed["namespaces"]
        .as_array()
        .expect("namespaces")
        .iter()
        .map(|n| n[0].as_str().unwrap().to_string())
        .collect();
    over_http.sort();

    let session = app.as_principal(principal("analyst", &["analysts"]));
    let mut in_process: Vec<String> = session
        .list_namespaces(None)
        .await
        .expect("list")
        .iter()
        .map(|n| n.join("."))
        .collect();
    in_process.sort();

    assert_eq!(
        over_http,
        vec!["open".to_string()],
        "HTTP shows only `open`"
    );
    assert_eq!(
        in_process, over_http,
        "the in-process listing must show exactly what HTTP shows"
    );
}

/// A write the caller may not perform is refused on both paths.
///
/// The analyst holds `Read` and `List` on `open` and nothing else, so creating a
/// table there is denied — but *visibly*, as `403`, because the caller can
/// already see the namespace. That distinction is the other half of the `404`
/// rule and is just as easy to get wrong in a second implementation.
#[tokio::test]
async fn a_forbidden_write_is_refused_visibly_on_both_paths() {
    let (app, _admin, analyst) = seeded().await;

    let (status, _) = http(
        &app,
        Method::POST,
        "/v1/namespaces/open/tables",
        &analyst,
        Some(json!({
            "name": "denied",
            "schema": { "type": "struct", "schema-id": 0, "fields": [] }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "HTTP refuses visibly");

    let session = app.as_principal(principal("analyst", &["analysts"]));
    let err = session
        .create_table(
            &ns(&["open"]),
            TableCreation::builder()
                .name("denied".to_string())
                .schema(
                    iceberg::spec::Schema::builder()
                        .with_schema_id(0)
                        .build()
                        .unwrap(),
                )
                .build(),
        )
        .await
        .expect_err("in-process must refuse too");

    assert_eq!(
        err.status_code(),
        StatusCode::FORBIDDEN,
        "the caller can see the namespace, so the refusal is visible: {err:?}"
    );
}

// ────────────────────────────────────────────────────────────────────────────
// Behaviour only the in-process path has
// ────────────────────────────────────────────────────────────────────────────

/// The full lifecycle works without a router.
///
/// This is the DX claim itself: a host holds the catalog as Rust types.
#[tokio::test]
async fn a_host_drives_the_whole_lifecycle_in_process() {
    let (app, _admin, _analyst) = seeded().await;
    let session = app.as_principal(principal("admin", &["admin"]));

    session
        .create_namespace(&ns(&["lab"]), HashMap::new())
        .await
        .expect("create namespace");
    assert!(session.namespace_exists(&ns(&["lab"])).await.unwrap());

    let creation = TableCreation::builder()
        .name("events".to_string())
        .schema(
            iceberg::spec::Schema::builder()
                .with_schema_id(0)
                .build()
                .unwrap(),
        )
        .build();
    session
        .create_table(&ns(&["lab"]), creation)
        .await
        .expect("create table");

    let ident = table(&["lab"], "events");
    assert!(session.table_exists(&ident).await.unwrap());
    session.load_table(&ident).await.expect("load table");

    let listed: Vec<String> = session
        .list_tables(&ns(&["lab"]))
        .await
        .expect("list tables")
        .iter()
        .map(|t| t.name().to_string())
        .collect();
    assert_eq!(listed, vec!["events".to_string()]);

    session
        .rename_table(&ident, &table(&["lab"], "renamed"))
        .await
        .expect("rename");
    assert!(!session.table_exists(&ident).await.unwrap());

    session
        .drop_table(&table(&["lab"], "renamed"), false)
        .await
        .expect("drop table");
    session
        .drop_namespace(&ns(&["lab"]))
        .await
        .expect("drop namespace");
    assert!(!session.namespace_exists(&ns(&["lab"])).await.unwrap());
}

/// The smallest view metadata a catalog will accept.
///
/// `ViewRepresentations` has private fields, so it is built through serde
/// exactly as the REST handler builds it.
fn view_metadata(
    namespace: &NamespaceIdent,
    name: &str,
    location: &str,
) -> iceberg::spec::ViewMetadata {
    use iceberg::ViewCreation;
    use iceberg::spec::{ViewMetadataBuilder, ViewRepresentations};

    let creation = ViewCreation::builder()
        .name(name.to_string())
        .location(location.to_string())
        .schema(
            iceberg::spec::Schema::builder()
                .with_schema_id(0)
                .build()
                .unwrap(),
        )
        .default_namespace(namespace.clone())
        .representations(
            serde_json::from_value::<ViewRepresentations>(json!([{
                "type": "sql",
                "sql": "SELECT 1",
                "dialect": "spark"
            }]))
            .expect("representation is well-formed"),
        )
        .summary(HashMap::from([(
            "operation".to_string(),
            "create".to_string(),
        )]))
        .properties(HashMap::new())
        .build();

    ViewMetadataBuilder::from_view_creation(creation)
        .expect("view creation is valid")
        .build()
        .expect("view metadata builds")
        .metadata
}

/// A host creates, commits and drops a view without a router.
///
/// `Session` promises that anything reachable through the server is reachable
/// in-process, with four stated exceptions — idempotency keys, conditional
/// loading, delegation negotiation and storage access. Views were a fifth that
/// nobody stated: a host could *list*, *load* and *drop* one but not create or
/// commit one, so the embedded surface could destroy a view it had no way to
/// make.
#[tokio::test]
async fn a_host_drives_a_views_whole_lifecycle_in_process() {
    let (app, _admin, _analyst) = seeded().await;
    let session = app.as_principal(principal("admin", &["admin"]));

    session
        .create_namespace(&ns(&["viewlab"]), HashMap::new())
        .await
        .expect("create namespace");

    let ident = table(&["viewlab"], "summary");
    let warehouse = app.state().default_warehouse.advertised().to_string();
    let location = format!("{warehouse}/viewlab/summary");

    let (created_at, _) = session
        .create_view(
            &ident,
            view_metadata(&ns(&["viewlab"]), "summary", &location),
        )
        .await
        .expect("create view");
    assert!(
        !created_at.is_empty(),
        "a created view names where it lives"
    );

    let (read_at, metadata) = session.load_view(&ident).await.expect("load view");

    let edited = metadata
        .into_builder()
        .set_properties(HashMap::from([(
            "comment".to_string(),
            "in-process".to_string(),
        )]))
        .expect("set properties")
        .build()
        .expect("build")
        .metadata;

    session
        .commit_view(&ident, &read_at, edited.clone())
        .await
        .expect("commit view");

    // The same edit again, from the same read, has lost its race — the guard is
    // the one the HTTP path uses, not a second opinion about it.
    let err = session
        .commit_view(&ident, &read_at, edited)
        .await
        .expect_err("a commit from a stale read must be refused");
    assert_eq!(
        err.status_code(),
        axum::http::StatusCode::CONFLICT,
        "a lost race is a conflict the host retries: {err}"
    );

    let (_, live) = session.load_view(&ident).await.expect("reload");
    assert_eq!(
        live.properties().get("comment").map(String::as_str),
        Some("in-process")
    );

    session.drop_view(&ident).await.expect("drop view");
    assert!(
        session.load_view(&ident).await.is_err(),
        "a dropped view is gone on this path too"
    );
}

/// A client-supplied location outside the warehouse is refused in-process too.
///
/// This is the confused-deputy check. An in-process path that skipped it would
/// let a host record a table whose files live under somebody else's prefix — and
/// that location later becomes the prefix of any credential the *HTTP* path
/// vends for the table, so the hole would open on the surface that still checks.
#[tokio::test]
async fn a_location_outside_the_warehouse_is_refused_in_process() {
    let (app, _admin, _analyst) = seeded().await;
    let session = app.as_principal(principal("admin", &["admin"]));

    let creation = TableCreation::builder()
        .name("escapee".to_string())
        .schema(
            iceberg::spec::Schema::builder()
                .with_schema_id(0)
                .build()
                .unwrap(),
        )
        .location("memory://somewhere-else/loot".to_string())
        .build();

    let err = session
        .create_table(&ns(&["open"]), creation)
        .await
        .expect_err("must be confined to the warehouse");

    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST, "{err:?}");
}

/// A namespace's recorded owner cannot be supplied by the caller.
///
/// Ownership is what every later decision authorizes against, so a caller able
/// to set it could place a namespace in another tenant and then act on it.
#[tokio::test]
async fn a_caller_cannot_set_the_recorded_owner() {
    let (app, _admin, _analyst) = seeded().await;
    let session = app.as_principal(principal("admin", &["admin"]));

    let mut properties = HashMap::new();
    properties.insert(
        "rustberg.internal.tenant-id".to_string(),
        "somebody-else".to_string(),
    );

    let err = session
        .create_namespace(&ns(&["forged"]), properties)
        .await
        .expect_err("reserved properties must be refused");

    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST, "{err:?}");
}

/// A session reports the obligations policy attached, so a host can honour them.
///
/// In-process there is no credential to withhold, so the no-broad-credentials
/// invariant can
/// only be *reported* rather than enforced. A host reading table files directly
/// has to check this — and it can only do that if it is exposed.
#[tokio::test]
async fn obligations_are_reported_to_the_host() {
    let (admin_key, admin_secret) = key("admin", &["admin"]);
    // A row filter is an Iceberg predicate, so a Cedar annotation carries it as
    // JSON — with the quotes escaped, because a Cedar annotation is a string.
    const RESTRICTED: &str = r#"
@row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
permit(
  principal in Rustberg::Group::"restricted",
  action == Rustberg::Action::"Read",
  resource in Rustberg::Tenant::"acme"
);
"#;
    let policies = format!("{POLICIES}{RESTRICTED}");

    let app = App::builder()
        .with_warehouse_location("memory://test")
        .with_default_tenant_id(TENANT)
        .with_policies(&policies)
        .with_api_keys(vec![admin_key])
        .build()
        .await
        .expect("build app");

    let (status, body) = http(
        &app,
        Method::POST,
        "/v1/namespaces",
        &admin_secret,
        Some(json!({ "namespace": ["data"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let admin = app.as_principal(principal("admin", &["admin"]));
    admin
        .create_table(
            &ns(&["data"]),
            TableCreation::builder()
                .name("people".to_string())
                .schema(
                    iceberg::spec::Schema::builder()
                        .with_schema_id(0)
                        .build()
                        .unwrap(),
                )
                .build(),
        )
        .await
        .expect("create table");

    let ident = table(&["data"], "people");

    // An unrestricted grant carries nothing.
    assert!(
        admin.obligations_for(&ident).await.unwrap().is_empty(),
        "an admin's grant attaches no filter"
    );

    // A grant carrying `@row_filter` reports it, so the host can refuse to read.
    let restricted = app.as_principal(principal("restricted-user", &["restricted"]));
    let obligations = restricted
        .obligations_for(&ident)
        .await
        .expect("restricted principal may still read metadata");
    assert!(
        !obligations.is_empty(),
        "a @row_filter must be visible to an embedding host, or it cannot honour it"
    );
}

/// A session is never printed with the secrets its state carries.
#[tokio::test]
async fn debug_output_names_the_principal_and_nothing_else() {
    let (app, _admin, _analyst) = seeded().await;
    let session = app.as_principal(principal("analyst", &["analysts"]));

    let rendered = format!("{session:?}");
    assert!(rendered.contains("analyst"), "the principal is useful");
    assert!(
        !rendered.contains("authenticator") && !rendered.contains("credential"),
        "state internals must not be rendered: {rendered}"
    );
}

/// Every API `site/content/docs/library.md` shows still exists and still has that signature.
///
/// The project already validates its documented TOML against the config schema
/// and its documented policies against the Cedar schema, for the same reason: a
/// guide that no longer compiles is worse than no guide, because a reader trusts
/// it. This is that check for the library page, which is the one surface whose
/// whole value is that a host can copy it and have it work.
///
/// Outcomes are ignored deliberately — the assertion is that the calls type-check
/// and run, not that this fixture has the tables.
#[tokio::test]
async fn the_documented_library_api_still_compiles() {
    use rustberg::auth::RequestContext;

    let app = App::builder()
        .with_catalog_url("memory://")
        .with_warehouse_location("memory://wh")
        .with_default_tenant_id(TENANT)
        .with_open_access()
        .build()
        .await
        .expect("build");

    let principal = Principal::embedded("svc-etl", TENANT)
        .with_role("writer")
        .build();

    let session = app.as_principal(principal.clone());
    let _forwarding_a_callers_address = app
        .as_principal(principal)
        .with_request_context(RequestContext::from_ip("10.0.0.1".parse().unwrap()));

    let namespace = ns(&["analytics", "web"]);
    let events = table(&["analytics", "web"], "events");

    let _ = session.load_table(&events).await;
    let _ = session.list_tables(&namespace).await;
    let mut page = session
        .list_tables_page(&namespace, PageRequest::first(100))
        .await;
    while let Ok(FilteredPage {
        next: Some(next), ..
    }) = page
    {
        page = session.list_tables_page(&namespace, next).await;
    }
    let _ = session.obligations_for(&events).await;
    let _ = session.list_namespaces(None).await;

    // The view block on that page.
    let summary = table(&["analytics"], "summary");
    if let Ok((location, metadata)) = session.load_view(&summary).await {
        let edited = metadata
            .into_builder()
            .set_properties(HashMap::from([(
                "comment".to_string(),
                "nightly rollup".to_string(),
            )]))
            .expect("set properties")
            .build()
            .expect("build")
            .metadata;
        let _ = session.commit_view(&summary, &location, edited).await;
    }

    // Tables: staged together, created together, one adopted elsewhere.
    session
        .create_namespace(&namespace, HashMap::new())
        .await
        .expect_err("its parent does not exist");
    let web = ns(&["web"]);
    session
        .create_namespace(&web, HashMap::new())
        .await
        .unwrap();
    let creation = TableCreation::builder()
        .name("orders".to_string())
        .schema(iceberg::spec::Schema::builder().build().unwrap())
        .build();
    let orders = session.stage_table(&web, creation).await.unwrap();
    session
        .commit_transaction(vec![TableCommit::create(&orders, Vec::new())])
        .await
        .unwrap();
    let forgotten = session.unregister_table(orders.identifier()).await.unwrap();
    session
        .register_table(orders.identifier(), forgotten.metadata_location().unwrap())
        .await
        .unwrap();
    app.shutdown().await;
}

/// The library page's test recipe: a reader's key is refused a write.
#[tokio::test]
async fn an_app_with_only_a_key_configured_enforces_the_shipped_policies() {
    let (reader, secret) = key("analyst", &["reader"]);
    let app = App::builder()
        .with_catalog_url("memory://")
        .with_warehouse_location("memory://warehouse")
        .with_default_tenant_id(TENANT)
        .with_api_keys([reader])
        .build()
        .await
        .expect("build");
    let request = Request::post("/v1/namespaces")
        .header("X-API-Key", &secret)
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"namespace":["analytics"]}"#))
        .unwrap();
    let response = app.clone().into_router().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    app.shutdown().await;
}

/// A session is safe to hold across tasks, which a host will do.
#[test]
fn a_session_is_send_and_sync() {
    fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<rustberg::catalog::Session>();
}

/// Deletion protection has to hold on both paths, or an embedding host bypasses
/// a guardrail every HTTP client sees. The `409` is the same on both.
#[tokio::test]
async fn a_protected_namespace_is_refused_on_both_paths() {
    let (app, admin_secret, _) = seeded().await;

    let (status, body) = http(
        &app,
        Method::POST,
        "/v1/namespaces",
        &admin_secret,
        Some(json!({
            "namespace": ["guarded"],
            "properties": { "rustberg.protected": "true" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "seed: {body}");

    // Over HTTP.
    let (status, body) = http(
        &app,
        Method::DELETE,
        "/v1/namespaces/guarded",
        &admin_secret,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // In process, as the same principal.
    let session = app.as_principal(principal("admin", &["admin"]));
    let err = session
        .drop_namespace(&ns(&["guarded"]))
        .await
        .expect_err("the library path must refuse it too");

    assert_eq!(
        err.status_code(),
        StatusCode::CONFLICT,
        "both paths must agree: {err}"
    );
    assert!(
        err.to_string().contains("rustberg.protected"),
        "and name the property to clear: {err}"
    );
}

/// A host creates several tables in one step, each written before it exists:
/// what an engine does over HTTP with `stage-create` and a transaction.
#[tokio::test]
async fn a_host_creates_staged_tables_in_one_transaction() {
    let (app, _admin, _analyst) = seeded().await;
    let session = app.as_principal(principal("admin", &["admin"]));

    let mut commits = Vec::new();
    for name in ["orders", "lines"] {
        let creation = TableCreation::builder()
            .name(name.to_string())
            .schema(iceberg::spec::Schema::builder().build().unwrap())
            .build();
        let staged = session
            .stage_table(&ns(&["open"]), creation)
            .await
            .expect("stage");
        let ident = table(&["open"], name);
        assert!(!session.table_exists(&ident).await.unwrap());
        commits.push(TableCommit::create(&staged, Vec::new()));
    }

    // Reading is not creating, whichever way the table is made.
    let analyst = app.as_principal(principal("analyst", &["analysts"]));
    let refused = analyst.commit_transaction(commits.clone()).await;
    assert!(
        matches!(refused, Err(AppError::Forbidden(_))),
        "{refused:?}"
    );

    let created = session.commit_transaction(commits).await.expect("commit");
    assert_eq!(created.len(), 2);
    assert!(
        session
            .table_exists(&table(&["open"], "lines"))
            .await
            .unwrap()
    );
}

/// A nested namespace belongs to whoever owns its parent, on both paths. The
/// in-process one decided against the caller's own tenant, which let a caller
/// plant a namespace inside another tenant's.
#[tokio::test]
async fn a_nested_namespace_is_decided_by_its_parents_owner() {
    let (app, _admin, _analyst) = seeded().await;
    let outsider = app.as_principal(
        Principal::embedded("outsider", "other")
            .with_roles(["admin"])
            .build(),
    );
    let refused = outsider
        .create_namespace(&ns(&["open", "planted"]), HashMap::new())
        .await;
    assert!(
        matches!(refused, Err(AppError::NoSuchNamespace(_))),
        "{refused:?}"
    );
}

/// One table the caller may not change refuses the whole transaction, and the
/// table it may change is left as it was. On both paths.
#[tokio::test]
async fn a_transaction_with_one_forbidden_table_changes_nothing() {
    let (app, admin, analyst) = seeded().await;
    let owner = app.as_principal(principal("admin", &["admin"]));
    let mine = table(&["open"], "mine");
    let theirs = table(&["secret"], "theirs");
    for ident in [&mine, &theirs] {
        let creation = TableCreation::builder()
            .name(ident.name().to_string())
            .schema(iceberg::spec::Schema::builder().build().unwrap())
            .build();
        owner
            .create_table(ident.namespace(), creation)
            .await
            .unwrap();
    }
    let location = async |ident: &TableIdent| {
        let table = owner.load_table(ident).await.unwrap();
        table.metadata_location().unwrap().to_string()
    };
    let before = (location(&mine).await, location(&theirs).await);

    let set = || {
        vec![iceberg::TableUpdate::SetProperties {
            updates: HashMap::from([("k".to_string(), "v".to_string())]),
        }]
    };
    let commits = [&mine, &theirs].map(|ident| TableCommit {
        table: ident.clone(),
        requirements: Vec::new(),
        updates: set(),
    });
    let loader = app.as_principal(principal("loader", &["loaders"]));
    loader
        .commit_table(&mine, Vec::new(), set())
        .await
        .expect("the loader may change its own table");
    let before = (location(&mine).await, before.1);
    let refused = loader.commit_transaction(commits.to_vec()).await;
    assert!(
        matches!(refused, Err(AppError::NoSuchTable(_))),
        "{refused:?}"
    );

    // Over HTTP the same, with a principal that may see neither.
    let changes: Vec<_> = [("open", "mine"), ("secret", "theirs")]
        .map(|(namespace, name)| {
            json!({
                "identifier": { "namespace": [namespace], "name": name },
                "requirements": [],
                "updates": [{ "action": "set-properties", "updates": { "k": "w" } }]
            })
        })
        .into();
    let body = json!({ "table-changes": changes });
    let (status, text) = http(
        &app,
        Method::POST,
        "/v1/transactions/commit",
        &analyst,
        Some(body.clone()),
    )
    .await;
    assert!(status.is_client_error(), "{status}: {text}");
    assert_eq!((location(&mine).await, location(&theirs).await), before);

    let (status, text) = http(
        &app,
        Method::POST,
        "/v1/transactions/commit",
        &admin,
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{text}");
}

/// A host takes what a listing does not name for gone, so a listing is complete
/// or an error. Whole and in pages, in process and over HTTP, for a caller that
/// sees everything and for one that does not.
#[tokio::test]
async fn a_listing_is_complete_whole_and_in_pages_on_both_surfaces() {
    const N: usize = 25;
    const LIMIT: usize = 10;

    let (app, admin_secret, analyst_secret) = seeded().await;
    let admin = app.as_principal(principal("admin", &["admin"]));
    let names = |prefix: &str| {
        (0..N)
            .map(|i| format!("{prefix}{i:02}"))
            .collect::<Vec<_>>()
    };
    // Roots that sort below and above any encoded cursor.
    for root in names("").into_iter().chain(names("z")) {
        admin
            .create_namespace(&ns(&[&root]), HashMap::new())
            .await
            .unwrap();
    }
    for parent in ["open", "secret"] {
        for child in names("c") {
            admin
                .create_namespace(&ns(&[parent, &child]), HashMap::new())
                .await
                .unwrap();
        }
        for name in names("t") {
            let creation = TableCreation::builder()
                .name(name)
                .schema(iceberg::spec::Schema::builder().build().unwrap())
                .build();
            admin.create_table(&ns(&[parent]), creation).await.unwrap();
        }
        for name in names("v") {
            let location = format!("memory://test/{parent}/{name}");
            let metadata = view_metadata(&ns(&[parent]), &name, &location);
            admin
                .create_view(&table(&[parent], &name), metadata)
                .await
                .unwrap();
        }
    }

    async fn over_http(
        app: &App,
        secret: &str,
        path: &str,
        field: &str,
        paged: bool,
    ) -> Vec<String> {
        let mut found = Vec::new();
        let mut token = paged.then(String::new);
        loop {
            let join = if path.contains('?') { '&' } else { '?' };
            let uri = match &token {
                Some(token) => format!("{path}{join}pageToken={token}&pageSize={LIMIT}"),
                None => path.to_string(),
            };
            let (status, body) = http(app, Method::GET, &uri, secret, None).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            for entry in body[field].as_array().unwrap() {
                let last = entry.as_array().map(|parts| parts.last().unwrap());
                found.push(last.unwrap_or(&entry["name"]).as_str().unwrap().to_string());
            }
            match body["next-page-token"].as_str() {
                Some(next) => token = Some(next.to_string()),
                None => return found,
            }
            assert!(found.len() <= 4 * N, "{uri} never ends");
        }
    }

    macro_rules! assert_listing {
        ($session:expr, $secret:expr, $expected:expr, $whole:expr, $page:expr, $path:expr, $field:expr, $name:expr) => {{
            let expected: Vec<String> = $expected;
            let whole: Vec<String> = $whole.await.unwrap().iter().map($name).collect();
            assert_eq!(whole, expected, "whole {}", $path);

            let mut paged = Vec::new();
            let mut next = Some(PageRequest::first(LIMIT));
            while let Some(request) = next {
                let page = $page(request).await.unwrap();
                paged.extend(page.items.iter().map($name));
                assert!(paged.len() <= 4 * N, "{} never ends", $path);
                next = page.next;
            }
            assert_eq!(paged, expected, "in pages {}", $path);

            for by_page in [false, true] {
                let served = over_http(&app, $secret, $path, $field, by_page).await;
                assert_eq!(served, expected, "over HTTP {}", $path);
            }
        }};
    }

    let last = |n: &NamespaceIdent| n.iter().next_back().unwrap().clone();
    let name = |t: &TableIdent| t.name().to_string();
    let analyst = app.as_principal(principal("analyst", &["analysts"]));
    let roots = names("")
        .into_iter()
        .chain(["open".into(), "secret".into()])
        .chain(names("z"));
    let everyone = [
        (&admin, &admin_secret, roots.collect::<Vec<_>>()),
        (&analyst, &analyst_secret, vec!["open".to_string()]),
    ];
    for (session, secret, roots) in everyone {
        let open = ns(&["open"]);
        assert_listing!(
            session,
            secret,
            roots,
            session.list_namespaces(None),
            |p| session.list_namespaces_page(None, p),
            "/v1/namespaces",
            "namespaces",
            last
        );
        assert_listing!(
            session,
            secret,
            names("c"),
            session.list_namespaces(Some(&open)),
            |p| session.list_namespaces_page(Some(&open), p),
            "/v1/namespaces?parent=open",
            "namespaces",
            last
        );
        assert_listing!(
            session,
            secret,
            names("t"),
            session.list_tables(&open),
            |p| session.list_tables_page(&open, p),
            "/v1/namespaces/open/tables",
            "identifiers",
            name
        );
        assert_listing!(
            session,
            secret,
            names("v"),
            session.list_views(&open),
            |p| session.list_views_page(&open, p),
            "/v1/namespaces/open/views",
            "identifiers",
            name
        );
    }

    // A position taken from a namespace the analyst may not see leads nowhere new.
    let foreign = admin
        .list_tables_page(&ns(&["secret"]), PageRequest::first(LIMIT))
        .await
        .unwrap()
        .next
        .unwrap();
    let page = analyst
        .list_tables_page(&ns(&["open"]), foreign)
        .await
        .unwrap();
    assert!(page.items.iter().all(|t| t.namespace() == &ns(&["open"])));
    analyst.list_tables(&ns(&["secret"])).await.unwrap_err();
}

/// A principal acts for one of the purposes it attests, as it does over HTTP:
/// acting for none would slip past every rule that tests one.
#[tokio::test]
async fn a_session_acts_for_a_purpose_its_principal_attests() {
    let app = App::builder()
        .with_warehouse_location("memory://purposes")
        .with_default_tenant_id(TENANT)
        .with_policies(
            r#"
            permit(principal, action, resource) when { resource.tenant == principal.tenant };
            forbid(principal, action, resource)
              when { context has purpose && context.purpose == "marketing" };
            "#,
        )
        .with_api_keys(vec![key("unused", &[]).0])
        .build()
        .await
        .expect("build app");
    let acting = |purposes: &[&str], named: Option<&str>| {
        let principal = Principal::embedded("p", TENANT)
            .with_purposes(purposes.iter().copied())
            .build();
        let facts = RequestContext {
            purpose: named.map(str::to_string),
            ..Default::default()
        };
        app.as_principal(principal).with_request_context(facts)
    };

    assert!(acting(&[], None).list_namespaces(None).await.is_ok());
    assert!(
        acting(&["billing"], None)
            .list_namespaces(None)
            .await
            .is_ok()
    );
    for refused in [
        // Its only purpose is the forbidden one, named or not.
        acting(&["marketing"], None),
        // Several, and none named.
        acting(&["billing", "marketing"], None),
        // One it does not attest.
        acting(&["marketing"], Some("billing")),
    ] {
        let answer = refused.list_namespaces(None).await;
        assert!(matches!(answer, Err(AppError::Forbidden(_))), "{answer:?}");
    }
    let named = acting(&["billing", "marketing"], Some("billing"));
    assert!(named.list_namespaces(None).await.is_ok());
}

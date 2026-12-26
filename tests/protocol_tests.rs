//! What the Iceberg REST specification promises a client, over HTTP: listings,
//! namespace properties, status codes, and `Idempotency-Key`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use rustberg::App;
use rustberg::credentials::{
    StorageCredential, StorageCredentialProvider, StorageCredentialRequest,
    StorageCredentialVendingError,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const KEY: &str = "01895c3e-8844-7fff-a5cb-7a583a3e51fe";

async fn app() -> (App, TempDir) {
    app_with(None).await
}

async fn app_with(credentials: Option<Arc<dyn StorageCredentialProvider>>) -> (App, TempDir) {
    let dir = TempDir::new().unwrap();
    let warehouse = dir.path().join("warehouse");
    std::fs::create_dir_all(&warehouse).unwrap();
    let mut builder = App::builder()
        .with_catalog_url(rustberg::location::url_from_path(dir.path()))
        .with_warehouse_location(rustberg::location::url_from_path(&warehouse))
        .with_default_tenant_id("default");
    if let Some(credentials) = credentials {
        builder = builder.with_credential_provider(credentials);
    }
    (builder.with_open_access().build().await.unwrap(), dir)
}

fn request(
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    match body {
        Some(body) => builder
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

async fn send(app: &App, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let response = app.clone().into_router().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    (
        parts.status,
        parts.headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post(app: &App, uri: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
    send(app, request(Method::POST, uri, &[], Some(body))).await
}

async fn get(app: &App, uri: &str) -> (StatusCode, HeaderMap, Value) {
    send(app, request(Method::GET, uri, &[], None)).await
}

/// Sends a mutation carrying `key`.
async fn keyed(
    app: &App,
    method: Method,
    uri: &str,
    key: &str,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    send(app, request(method, uri, &[("Idempotency-Key", key)], body)).await
}

fn replayed(headers: &HeaderMap) -> bool {
    headers.contains_key("idempotency-key-used")
}

async fn namespace(app: &App, name: &str) {
    let (status, _, body) = post(app, "/v1/namespaces", json!({ "namespace": [name] })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn table(name: &str) -> Value {
    json!({
        "name": name,
        "schema": {
            "type": "struct",
            "fields": [{ "id": 1, "name": "id", "required": true, "type": "long" }]
        }
    })
}

fn view(name: &str) -> Value {
    json!({
        "name": name,
        "schema": {
            "type": "struct",
            "fields": [{ "id": 1, "name": "id", "required": true, "type": "long" }]
        },
        "view-version": {
            "version-id": 1, "timestamp-ms": 1, "schema-id": 0,
            "representations": [{ "type": "sql", "sql": "select 1", "dialect": "spark" }],
            "default-namespace": ["ns"],
            "summary": {}
        },
        "properties": {}
    })
}

async fn a_table(app: &App, name: &str) -> Value {
    let (status, _, body) = post(app, "/v1/namespaces/ns/tables", table(name)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn a_view(app: &App, name: &str) -> Value {
    let (status, _, body) = post(app, "/v1/namespaces/ns/views", view(name)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn set_property(key: &str, value: &str) -> Value {
    json!({ "action": "set-properties", "updates": { key: value } })
}

// ── Listings ────────────────────────────────────────────────────────────────

/// No `pageToken` means the client does not page, so everything comes back at
/// once — `pageSize` or not. An empty one asks for the first page.
#[tokio::test]
async fn a_listing_is_cut_only_for_a_client_that_pages() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;
    for i in 0..103 {
        namespace(&app, &format!("n{i:03}")).await;
        a_table(&app, &format!("t{i:03}")).await;
        a_view(&app, &format!("v{i:03}")).await;
    }

    for (uri, field, expected) in [
        ("/v1/namespaces", "namespaces", 104),
        ("/v1/namespaces/ns/tables", "identifiers", 103),
        ("/v1/namespaces/ns/views", "identifiers", 103),
    ] {
        for query in ["", "?pageSize=2"] {
            let (status, _, body) = get(&app, &format!("{uri}{query}")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                body[field].as_array().unwrap().len(),
                expected,
                "{uri}{query}"
            );
            assert!(body["next-page-token"].is_null(), "{uri}{query}");
        }

        let (_, _, body) = get(&app, &format!("{uri}?pageToken=")).await;
        assert_eq!(body[field].as_array().unwrap().len(), 100, "{uri}");
        assert!(body["next-page-token"].is_string(), "{uri}");

        let (_, _, body) = get(&app, &format!("{uri}?pageToken=&pageSize=2")).await;
        assert_eq!(body[field].as_array().unwrap().len(), 2, "{uri}");
        assert!(body["next-page-token"].is_string(), "{uri}");
    }
}

/// The spec treats an empty `parent` as an absent one.
#[tokio::test]
async fn an_empty_parent_lists_the_root() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;
    let (status, _, body) = get(&app, "/v1/namespaces?parent=").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["namespaces"], json!([["ns"]]));
}

// ── Namespace properties ────────────────────────────────────────────────────

/// Concurrent updates each land: none is written over by another that read the
/// properties before it.
#[tokio::test]
async fn concurrent_property_updates_all_survive() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;

    let updates = (0..24).map(|i| {
        let app = app.clone();
        let mut updates = serde_json::Map::new();
        updates.insert(format!("k{i}"), json!("v"));
        if i == 0 {
            updates.insert("rustberg.protected".into(), json!("true"));
        }
        tokio::spawn(async move {
            post(
                &app,
                "/v1/namespaces/ns/properties",
                json!({ "removals": [], "updates": updates }),
            )
            .await
        })
    });
    for update in futures::future::join_all(updates).await {
        assert_eq!(update.unwrap().0, StatusCode::OK);
    }

    let (_, _, body) = get(&app, "/v1/namespaces/ns").await;
    let kept = body["properties"].as_object().unwrap();
    assert_eq!(kept.len(), 25, "updates were lost: {body}");
    assert_eq!(kept["rustberg.protected"], "true");
}

/// `removals` and `updates` are each optional, and what was removed, missing and
/// updated is reported.
#[tokio::test]
async fn a_property_update_needs_only_the_field_it_uses() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;
    let uri = "/v1/namespaces/ns/properties";

    let (status, _, body) = post(&app, uri, json!({ "updates": { "a": "1" } })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["updated"], json!(["a"]));

    let (status, _, body) = post(&app, uri, json!({ "removals": ["a", "b"] })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["removed"], json!(["a"]));
    assert_eq!(body["missing"], json!(["b"]));
}

#[tokio::test]
async fn a_key_both_removed_and_updated_is_unprocessable() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;
    let (status, _, body) = post(
        &app,
        "/v1/namespaces/ns/properties",
        json!({ "removals": ["a"], "updates": { "a": "1" } }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["type"], "UnprocessableEntityException");
}

// ── Status codes ────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_rename_answers_no_content() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;
    a_table(&app, "a").await;
    let (status, _, _) = post(&app, "/v1/tables/rename", rename("a", "b")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

fn rename(from: &str, to: &str) -> Value {
    json!({
        "source": { "namespace": ["ns"], "name": from },
        "destination": { "namespace": ["ns"], "name": to }
    })
}

// ── Idempotency ─────────────────────────────────────────────────────────────

/// Every mutation, sent twice with one key, runs once and answers alike.
///
/// Each would fail or change something the second time, so a plain second
/// success is a replay.
#[tokio::test]
async fn every_mutation_replays_under_one_key() {
    let (app, dir) = app().await;
    namespace(&app, "ns").await;
    namespace(&app, "gone").await;
    a_table(&app, "dropped").await;
    a_table(&app, "renamed").await;
    a_table(&app, "committed").await;
    a_table(&app, "transacted").await;
    a_view(&app, "vdropped").await;
    a_view(&app, "vrenamed").await;
    a_view(&app, "vcommitted").await;
    let _ = &dir;

    // Released pointers, to register again.
    let mut locations = Vec::new();
    for name in ["released", "adopted"] {
        locations.push(a_table(&app, name).await["metadata-location"].clone());
    }
    let vlocation = a_view(&app, "vadopted").await["metadata-location"].clone();
    for uri in ["tables/adopted", "views/vadopted"] {
        let uri = format!("/v1/namespaces/ns/{uri}");
        let (status, _, _) = send(&app, request(Method::DELETE, &uri, &[], None)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    let commit = json!({ "requirements": [], "updates": [set_property("k", "v")] });
    let transaction = json!({ "table-changes": [{
        "identifier": { "namespace": ["ns"], "name": "transacted" },
        "requirements": [], "updates": [set_property("k", "v")]
    }] });

    let cases: Vec<(Method, &str, Option<Value>)> = vec![
        (
            Method::POST,
            "/v1/namespaces",
            Some(json!({ "namespace": ["fresh"] })),
        ),
        (Method::DELETE, "/v1/namespaces/gone", None),
        (
            Method::POST,
            "/v1/namespaces/ns/properties",
            Some(json!({ "updates": { "a": "b" } })),
        ),
        (
            Method::POST,
            "/v1/namespaces/ns/tables",
            Some(table("created")),
        ),
        (
            Method::POST,
            "/v1/namespaces/ns/tables/committed",
            Some(commit),
        ),
        (Method::DELETE, "/v1/namespaces/ns/tables/dropped", None),
        (
            Method::POST,
            "/v1/namespaces/ns/tables/released/unregister",
            None,
        ),
        (
            Method::POST,
            "/v1/tables/rename",
            Some(rename("renamed", "renamed2")),
        ),
        (
            Method::POST,
            "/v1/namespaces/ns/register",
            Some(json!({ "name": "adopted", "metadata-location": locations[1] })),
        ),
        (Method::POST, "/v1/transactions/commit", Some(transaction)),
        (
            Method::POST,
            "/v1/namespaces/ns/views",
            Some(view("vcreated")),
        ),
        (
            Method::POST,
            "/v1/namespaces/ns/views/vcommitted",
            Some(json!({ "updates": [set_property("k", "v")] })),
        ),
        (Method::DELETE, "/v1/namespaces/ns/views/vdropped", None),
        (
            Method::POST,
            "/v1/views/rename",
            Some(rename("vrenamed", "vrenamed2")),
        ),
        (
            Method::POST,
            "/v1/namespaces/ns/register-view",
            Some(json!({ "name": "vadopted", "metadata-location": vlocation })),
        ),
    ];

    for (i, (method, uri, body)) in cases.into_iter().enumerate() {
        let key = format!("key-{i}");
        let first = keyed(&app, method.clone(), uri, &key, body.clone()).await;
        assert!(
            first.0.is_success(),
            "{method} {uri}: {} {}",
            first.0,
            first.2
        );
        assert!(
            !replayed(&first.1),
            "{method} {uri} ran, it was not replayed"
        );

        let second = keyed(&app, method.clone(), uri, &key, body).await;
        assert_eq!(second.0, first.0, "{method} {uri}: {}", second.2);
        assert_eq!(second.2, first.2, "{method} {uri}");
        assert!(replayed(&second.1), "{method} {uri} ran twice");
    }
}

/// One key names one request. Answering a different one from its receipt would
/// report work that was never done.
#[tokio::test]
async fn a_key_reused_for_another_request_is_refused() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;
    a_table(&app, "t").await;
    let change = |value: &str| {
        json!({ "table-changes": [{
            "identifier": { "namespace": ["ns"], "name": "t" },
            "requirements": [], "updates": [set_property("k", value)]
        }] })
    };

    let uri = "/v1/transactions/commit";
    let (status, _, _) = keyed(&app, Method::POST, uri, KEY, Some(change("1"))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Another body, and another operation altogether.
    let (status, _, body) = keyed(&app, Method::POST, uri, KEY, Some(change("2"))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, _, _) = keyed(
        &app,
        Method::POST,
        "/v1/namespaces/ns/tables",
        KEY,
        Some(table("other")),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _) = keyed(
        &app,
        Method::DELETE,
        "/v1/namespaces/ns/tables/t",
        KEY,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // The same request spelled differently is still the same request.
    let respelled = r#"{ "table-changes": [{ "updates": [{ "updates": {"k":"1"}, "action":"set-properties" }],
        "requirements": [], "identifier": { "name": "t", "namespace": ["ns"] } }] }"#;
    let respelled = Request::builder()
        .method(Method::POST)
        .uri("/v1/some-prefix/transactions/commit")
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", KEY)
        .body(Body::from(respelled))
        .unwrap();
    let (status, headers, body) = send(&app, respelled).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(replayed(&headers));
}

/// A `409` is an answer too: replayed even once the conflict is gone, so a
/// client that lost the answer cannot get a different one.
#[tokio::test]
async fn a_deterministic_refusal_is_replayed() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;
    a_table(&app, "t").await;

    let uri = "/v1/namespaces/ns/tables";
    let first = keyed(&app, Method::POST, uri, KEY, Some(table("t"))).await;
    assert_eq!(first.0, StatusCode::CONFLICT);

    let drop = request(Method::DELETE, "/v1/namespaces/ns/tables/t", &[], None);
    assert_eq!(send(&app, drop).await.0, StatusCode::NO_CONTENT);

    let second = keyed(&app, Method::POST, uri, KEY, Some(table("t"))).await;
    assert_eq!(second.0, StatusCode::CONFLICT);
    assert_eq!(second.2, first.2);
    assert!(replayed(&second.1));
}

/// Attempts racing under one key are one operation: the rest wait for the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_attempts_under_one_key_run_once() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;

    let attempts = (0..16).map(|_| {
        let app = app.clone();
        tokio::spawn(async move {
            keyed(
                &app,
                Method::POST,
                "/v1/namespaces/ns/tables",
                KEY,
                Some(table("t")),
            )
            .await
        })
    });
    let answers: Vec<_> = futures::future::join_all(attempts)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();

    assert!(
        answers.iter().all(|a| a.0 == StatusCode::OK),
        "one of them ran again"
    );
    assert_eq!(answers.iter().filter(|a| !replayed(&a.1)).count(), 1);
}

/// A client that hangs up at any moment can retry with its key and be told the
/// table was created, never that it already exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_hangs_up_can_retry() {
    let (app, _dir) = app().await;
    namespace(&app, "ns").await;

    for i in 0..60u64 {
        let (name, key) = (format!("t{i}"), format!("key-{i}"));
        let attempt = || {
            keyed(
                &app,
                Method::POST,
                "/v1/namespaces/ns/tables",
                &key,
                Some(table(&name)),
            )
        };
        let _ = tokio::time::timeout(Duration::from_micros(i * 250), attempt()).await;
        let (status, _, body) = attempt().await;
        assert_eq!(
            status,
            StatusCode::OK,
            "hung up after {}us: {body}",
            i * 250
        );
    }
}

/// Refuses to mint a credential while `down`.
#[derive(Debug)]
struct Flaky {
    down: AtomicBool,
}

#[async_trait::async_trait]
impl StorageCredentialProvider for Flaky {
    async fn vend_credentials(
        &self,
        request: &StorageCredentialRequest,
    ) -> Result<Vec<StorageCredential>, StorageCredentialVendingError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StorageCredentialVendingError::AwsStsError("down".into()));
        }
        Ok(vec![StorageCredential::s3(
            &request.table_location,
            "ACCESS",
            "minted-secret",
            None,
        )])
    }
    fn supports_location(&self, _: &str) -> bool {
        true
    }
}

/// The table exists once the create has run, whatever the credential exchange
/// says afterwards, so the retry reports the table — with a credential minted for
/// the retry, since none is ever kept.
#[tokio::test]
async fn a_failed_credential_exchange_does_not_lose_the_receipt() {
    let provider = Arc::new(Flaky {
        down: AtomicBool::new(true),
    });
    let (app, _dir) = app_with(Some(provider.clone())).await;
    namespace(&app, "ns").await;

    let create = || {
        let headers = [
            ("Idempotency-Key", KEY),
            ("X-Iceberg-Access-Delegation", "vended-credentials"),
        ];
        send(
            &app,
            request(
                Method::POST,
                "/v1/namespaces/ns/tables",
                &headers,
                Some(table("t")),
            ),
        )
    };
    assert_eq!(create().await.0, StatusCode::SERVICE_UNAVAILABLE);

    provider.down.store(false, Ordering::SeqCst);
    let (status, headers, body) = create().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(replayed(&headers));
    assert!(body["metadata"]["table-uuid"].is_string());
    assert!(body["storage-credentials"].is_array(), "{body}");
}

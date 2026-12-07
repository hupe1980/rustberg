//! Labels and purpose under policy: a classification set with the schema, read
//! by Cedar as tags and by `@mask_label` as a mask, and a purpose the credential
//! attests rather than the caller claims.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use rustberg::App;
use rustberg::auth::ApiKeyBuilder;
use serde_json::{Value, json};
use tower::ServiceExt;

const POLICIES: &str = r#"
permit(principal in Rustberg::Group::"admin", action, resource)
  when { resource.tenant == principal.tenant };

@mask_label("classification=pii")
permit(principal in Rustberg::Group::"analyst",
       action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
       resource) when { resource.tenant == principal.tenant };

@mask_label("classification=pii")
permit(principal in Rustberg::Group::"auditor",
       action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
       resource) when { resource.tenant == principal.tenant };

@column_mask("email")
permit(principal in Rustberg::Group::"auditor",
       action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
       resource) when { resource.tenant == principal.tenant };

permit(principal in Rustberg::Group::"trainer",
       action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
       resource) when { resource.tenant == principal.tenant };

permit(principal in Rustberg::Group::"writer",
       action in [Rustberg::Action::"Read", Rustberg::Action::"List",
                  Rustberg::Action::"Create", Rustberg::Action::"Update"],
       resource) when { resource.tenant == principal.tenant };

forbid(principal, action == Rustberg::Action::"Read", resource is Rustberg::Table)
  when { context has purpose && context.purpose == "model-training" }
  unless { resource.hasTag("training") && resource.getTag("training") == "allowed" };
"#;

struct Fixture {
    app: App,
    admin: String,
    analyst: String,
    auditor: String,
    trainer: String,
    multi: String,
    writer: String,
    stranger: String,
}

async fn fixture() -> Fixture {
    let build = |name: &str, role: &str, purposes: &[&str]| {
        let (key, secret) = ApiKeyBuilder::new(name, "acme")
            .with_role(role)
            .with_purposes(purposes.iter().copied())
            .build();
        (key, secret.to_string())
    };
    let (k1, admin) = build("admin", "admin", &[]);
    let (k2, analyst) = build("analyst", "analyst", &["analytics"]);
    let (k3, auditor) = build("auditor", "auditor", &[]);
    let (k4, trainer) = build("trainer", "trainer", &["model-training"]);
    let (k5, multi) = build("multi", "trainer", &["analytics", "model-training"]);
    let (k6, writer) = build("writer", "writer", &[]);
    let (k7, stranger) = build("stranger", "nobody", &[]);
    let (app, _) = App::builder()
        .with_warehouse_location("memory://labels")
        .with_default_tenant_id("acme")
        .with_policies(POLICIES)
        .with_api_keys(vec![k1, k2, k3, k4, k5, k6, k7])
        .build_with_api_keys()
        .await
        .expect("build app");
    let f = Fixture {
        app,
        admin,
        analyst,
        auditor,
        trainer,
        multi,
        writer,
        stranger,
    };
    let (status, body) = send(
        &f,
        Method::POST,
        "/v1/namespaces",
        &f.admin,
        None,
        Some(json!({ "namespace": ["crm"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The request numbers its fields from 10; the catalog renumbers from 1.
    let (status, body) = send(
        &f,
        Method::POST,
        "/v1/namespaces/crm/tables",
        &f.admin,
        None,
        Some(json!({
            "name": "people",
            "schema": { "type": "struct", "fields": [
                { "id": 10, "name": "id", "required": true, "type": "long" },
                { "id": 11, "name": "ssn", "required": false, "type": "string" },
                { "id": 12, "name": "email", "required": false, "type": "string" }
            ]},
            "labels": {
                "object-labels": { "owner": "crm-team" },
                "fields": [
                    { "field-id": 11, "labels": { "classification": "pii" } },
                    { "field-id": 12, "labels": { "classification": "pii" } }
                ]
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    f
}

async fn send(
    f: &Fixture,
    method: Method,
    uri: &str,
    secret: &str,
    purpose: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-API-Key", secret);
    if let Some(purpose) = purpose {
        builder = builder.header("Rustberg-Purpose", purpose);
    }
    let request = match body {
        Some(json) => builder
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::to_vec(&json).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = f.app.clone().into_router().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn id_of(load: &Value, name: &str) -> i64 {
    load["metadata"]["schemas"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["fields"].as_array().unwrap())
        .find(|f| f["name"] == name)
        .unwrap_or_else(|| panic!("no field {name}"))["id"]
        .as_i64()
        .unwrap()
}

fn masked(load: &Value) -> Vec<i64> {
    let mut ids: Vec<i64> = load["read-restrictions"]["required-column-projections"]
        .as_array()
        .map(|a| a.iter().map(|p| p["field-id"].as_i64().unwrap()).collect())
        .unwrap_or_default();
    ids.sort_unstable();
    ids
}

const PEOPLE: &str = "/v1/namespaces/crm/tables/people";

/// Created with labels keyed by the request's ids, served on the ids the
/// catalog assigned — which a label keyed by the request's id would miss.
#[tokio::test]
async fn labels_set_at_creation_follow_the_columns_the_catalog_renumbered() {
    let f = fixture().await;
    let (status, load) = send(&f, Method::GET, PEOPLE, &f.admin, None, None).await;
    assert_eq!(status, StatusCode::OK, "{load}");
    let ssn = id_of(&load, "ssn");
    assert_ne!(ssn, 11, "the catalog renumbers a created schema");
    let fields = load["labels"]["fields"].as_array().unwrap();
    let labelled: Vec<i64> = fields
        .iter()
        .map(|f| f["field-id"].as_i64().unwrap())
        .collect();
    assert!(labelled.contains(&ssn), "{load}");
    assert_eq!(load["labels"]["object-labels"]["owner"], "crm-team");
}

/// One policy, no column names: every field labelled `pii` is withheld — and
/// still is after the column is renamed, because the label is on the field-id.
#[tokio::test]
async fn a_mask_by_label_follows_the_field_through_a_rename() {
    let f = fixture().await;
    let (_, load) = send(&f, Method::GET, PEOPLE, &f.analyst, None, None).await;
    let (ssn, email) = (id_of(&load, "ssn"), id_of(&load, "email"));
    let mut both = vec![ssn, email];
    both.sort_unstable();
    assert_eq!(masked(&load), both, "{load}");

    // Rename `ssn` to `tax_id`: same field-id, new name.
    let (_, admin_load) = send(&f, Method::GET, PEOPLE, &f.admin, None, None).await;
    let schema_id = admin_load["metadata"]["current-schema-id"].clone();
    let (status, body) = send(&f, Method::POST, PEOPLE, &f.admin, None, Some(json!({
        "requirements": [{ "type": "assert-current-schema-id", "current-schema-id": schema_id }],
        "updates": [
            { "action": "add-schema", "schema": { "type": "struct", "schema-id": 1, "fields": [
                { "id": id_of(&load, "id"), "name": "id", "required": true, "type": "long" },
                { "id": ssn, "name": "tax_id", "required": false, "type": "string" },
                { "id": email, "name": "email", "required": false, "type": "string" }
            ]}},
            { "action": "set-current-schema", "schema-id": -1 }
        ]
    }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, after) = send(&f, Method::GET, PEOPLE, &f.analyst, None, None).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(
        masked(&after),
        both,
        "the renamed field is still masked: {after}"
    );
}

/// Masks are intersected over field-ids, not over the words that selected
/// them: `email` by name on one permit and by label on another is withheld by
/// both, and `ssn` — selected only by the first — is granted by the second.
#[tokio::test]
async fn a_name_and_a_label_selecting_one_field_both_withhold_it() {
    let f = fixture().await;
    let (_, load) = send(&f, Method::GET, PEOPLE, &f.auditor, None, None).await;
    assert_eq!(masked(&load), vec![id_of(&load, "email")], "{load}");
}

/// A label write moves the ETag: the response carries labels, and a client
/// holding the old tag must not be told it is current.
#[tokio::test]
async fn a_label_write_invalidates_the_cached_load() {
    let f = fixture().await;
    let request = |etag: Option<&str>| {
        let mut b = Request::builder().uri(PEOPLE).header("X-API-Key", &f.admin);
        if let Some(etag) = etag {
            b = b.header("If-None-Match", etag);
        }
        b.body(Body::empty()).unwrap()
    };
    let first = f
        .app
        .clone()
        .into_router()
        .oneshot(request(None))
        .await
        .unwrap();
    let etag = first.headers()["etag"].to_str().unwrap().to_string();
    let again = f
        .app
        .clone()
        .into_router()
        .oneshot(request(Some(&etag)))
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::NOT_MODIFIED);

    let (status, body) = send(
        &f,
        Method::PUT,
        "/management/v1/namespaces/crm/tables/people/labels",
        &f.admin,
        None,
        Some(json!({ "object-labels": { "owner": "data-platform" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let after = f
        .app
        .clone()
        .into_router()
        .oneshot(request(Some(&etag)))
        .await
        .unwrap();
    assert_eq!(
        after.status(),
        StatusCode::OK,
        "a label change is a new representation"
    );
}

/// Labels decide what is masked, so changing them is administering the table
/// (`Manage`), not writing to it: a writer who could drop `classification=pii`
/// would unmask the column for every analyst.
#[tokio::test]
async fn only_a_table_administrator_can_relabel() {
    let f = fixture().await;
    for (who, key) in [("reader", &f.analyst), ("writer", &f.writer)] {
        let (status, _) = send(
            &f,
            Method::PUT,
            "/management/v1/namespaces/crm/tables/people/labels",
            key,
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a {who} relabelled the table"
        );
    }
}

/// Labels say which columns are sensitive; a caller who may not read the table
/// learns that no more than it learns the table exists.
#[tokio::test]
async fn labels_are_read_only_by_a_reader_of_the_table() {
    let f = fixture().await;
    let uri = "/management/v1/namespaces/crm/tables/people/labels";
    let (status, _) = send(&f, Method::GET, uri, &f.stranger, None, None).await;
    let (load, _) = send(
        &f,
        Method::GET,
        "/v1/namespaces/crm/tables/people",
        &f.stranger,
        None,
        None,
    )
    .await;
    assert!(
        status.is_client_error() && status == load,
        "labels answered {status}, a load {load}"
    );
    let (status, body) = send(&f, Method::GET, uri, &f.analyst, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["object-labels"]["owner"], "crm-team");
}

/// A model-training job reads only tables labelled for training: the table's
/// object labels are its Cedar tags, and the purpose is the credential's.
#[tokio::test]
async fn a_training_purpose_reads_only_tables_labelled_for_training() {
    let f = fixture().await;
    let (status, _) = send(&f, Method::GET, PEOPLE, &f.trainer, None, None).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "unlabelled for training: refused"
    );

    let (status, body) = send(
        &f,
        Method::PUT,
        "/management/v1/namespaces/crm/tables/people/labels",
        &f.admin,
        None,
        Some(json!({ "object-labels": { "training": "allowed" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = send(&f, Method::GET, PEOPLE, &f.trainer, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The header selects among the credential's purposes and never adds one; a
/// credential with several must say which, or it would act for none and slip
/// past every policy that tests one.
#[tokio::test]
async fn a_purpose_is_attested_by_the_credential_not_claimed_by_the_caller() {
    let f = fixture().await;
    let (status, body) = send(&f, Method::GET, PEOPLE, &f.trainer, Some("analytics"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, body) = send(&f, Method::GET, PEOPLE, &f.multi, None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, _) = send(
        &f,
        Method::GET,
        PEOPLE,
        &f.multi,
        Some("model-training"),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "acting for training: the forbid applies"
    );

    let (status, body) = send(&f, Method::GET, PEOPLE, &f.multi, Some("analytics"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Labels must name fields the schema has, and a staged create cannot carry
/// them — there is no table to hold them until the commit.
#[tokio::test]
async fn labels_on_a_field_that_does_not_exist_are_refused() {
    let f = fixture().await;
    let (status, body) = send(
        &f,
        Method::PUT,
        "/management/v1/namespaces/crm/tables/people/labels",
        &f.admin,
        None,
        Some(json!({ "fields": [{ "field-id": 999, "labels": { "a": "b" } }] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = send(
        &f,
        Method::POST,
        "/v1/namespaces/crm/tables",
        &f.admin,
        None,
        Some(json!({
            "name": "staged", "stage-create": true,
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" }]},
            "labels": { "fields": [{ "field-id": 1, "labels": { "a": "b" } }] }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

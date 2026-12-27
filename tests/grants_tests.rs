//! Grants: access a data owner approves, for one purpose, until it lapses.
//!
//! A grant is data a policy reads (`context has grant`), never a policy of its
//! own, so the operator's permit that reads it carries the masks.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use rustberg::App;
use rustberg::auth::ApiKeyBuilder;
use serde_json::{Value, json};
use tower::ServiceExt;

/// Stewards own `crm`; a grant opens a table for Read, with PII masked.
const POLICIES: &str = r#"
permit(principal in Rustberg::Group::"admin", action, resource)
  when { resource.tenant == principal.tenant };

permit(principal in Rustberg::Group::"steward",
       action in [Rustberg::Action::"Read", Rustberg::Action::"List", Rustberg::Action::"Manage"],
       resource) when { resource.tenant == principal.tenant };

permit(principal in Rustberg::Group::"analyst",
       action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
       resource) when { resource.tenant == principal.tenant };

@mask_label("classification=pii")
permit(principal, action == Rustberg::Action::"Read", resource is Rustberg::Table)
  when { context has grant && resource.tenant == principal.tenant };
"#;

struct Fixture {
    app: App,
    admin: String,
    steward: String,
    analyst: String,
    scientist: String,
    multi: String,
    outsider: String,
}

async fn fixture_with(policies: &str) -> Fixture {
    let build_in = |tenant: &str, name: &str, role: &str, purposes: &[&str]| {
        let (key, secret) = ApiKeyBuilder::new(name, tenant)
            .with_role(role)
            .with_purposes(purposes.iter().copied())
            .build();
        (key, secret.to_string())
    };
    let build = |name: &str, role: &str, purposes: &[&str]| build_in("acme", name, role, purposes);
    let (k6, outsider) = build_in("globex", "outsider", "steward", &["model-training"]);
    let (k1, admin) = build("admin", "admin", &[]);
    let (k2, steward) = build("steward", "steward", &["model-training"]);
    let (k3, analyst) = build("analyst", "analyst", &[]);
    let (k4, scientist) = build("scientist", "scientist", &["model-training"]);
    let (k5, multi) = build("multi", "scientist", &["model-training", "analytics"]);
    let app = App::builder()
        .with_warehouse_location("memory://grants")
        .with_default_tenant_id("acme")
        .with_policies(policies)
        .with_api_keys(vec![k1, k2, k3, k4, k5, k6])
        .build()
        .await
        .expect("build app");
    let f = Fixture {
        app,
        admin,
        steward,
        analyst,
        scientist,
        multi,
        outsider,
    };
    let (status, body) = send(
        &f,
        Method::POST,
        "/v1/namespaces",
        &f.admin,
        json!({ "namespace": ["crm"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = send(
        &f,
        Method::POST,
        "/v1/namespaces/crm/tables",
        &f.admin,
        json!({
            "name": "people",
            "schema": { "type": "struct", "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" },
                { "id": 2, "name": "email", "required": false, "type": "string" }
            ]},
            "labels": { "fields": [{ "field-id": 2, "labels": { "classification": "pii" } }] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    f
}

async fn fixture() -> Fixture {
    fixture_with(POLICIES).await
}

async fn send(
    f: &Fixture,
    method: Method,
    uri: &str,
    key: &str,
    body: Value,
) -> (StatusCode, Value) {
    send_as(f, method, uri, key, None, body).await
}

async fn send_as(
    f: &Fixture,
    method: Method,
    uri: &str,
    key: &str,
    purpose: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header("X-API-Key", key);
    if let Some(purpose) = purpose {
        builder = builder.header("Rustberg-Purpose", purpose);
    }
    let request = if method == Method::GET {
        builder.body(Body::empty()).unwrap()
    } else {
        builder
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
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

const TABLE: &str = "/v1/namespaces/crm/tables/people";
const GRANTS: &str = "/management/v1/namespaces/crm/tables/people/grants";

async fn request(f: &Fixture, key: &str, days: u32) -> String {
    let (status, body) = send(
        f,
        Method::POST,
        GRANTS,
        key,
        json!({ "purpose": "model-training", "days": days, "reason": "churn model" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    body["id"].as_str().unwrap().to_string()
}

async fn decide(f: &Fixture, key: &str, id: &str, verb: &str) -> (StatusCode, Value) {
    send(
        f,
        Method::POST,
        &format!("{GRANTS}/{id}/{verb}"),
        key,
        json!({}),
    )
    .await
}

fn masked(load: &Value) -> Vec<i64> {
    load["read-restrictions"]["required-column-projections"]
        .as_array()
        .map(|a| a.iter().map(|p| p["field-id"].as_i64().unwrap()).collect())
        .unwrap_or_default()
}

/// An owner approves; the requester reads, masked as the operator's
/// grant permit says; once the grant lapses the table is gone again.
#[tokio::test]
async fn an_approved_grant_opens_the_table_masked_until_it_expires() {
    let f = fixture().await;
    let (status, _) = send(&f, Method::GET, TABLE, &f.scientist, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no access before a grant");

    let id = request(&f, &f.scientist, 7).await;
    let (status, inbox) = send(
        &f,
        Method::GET,
        "/management/v1/grants",
        &f.steward,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    assert_eq!(
        inbox["review"][0]["id"],
        id.as_str(),
        "the owner sees the request: {inbox}"
    );
    assert_eq!(inbox["review"][0]["principal"]["id"], "scientist");

    let (status, _) = send(&f, Method::GET, TABLE, &f.scientist, Value::Null).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a pending request grants nothing"
    );

    let (status, grant) = decide(&f, &f.steward, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    assert_eq!(grant["state"], "approved");
    assert!(grant["expires-at"].is_string());

    let (status, load) = send(&f, Method::GET, TABLE, &f.scientist, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{load}");
    assert_eq!(
        masked(&load),
        vec![2],
        "the grant permit's mask applies: {load}"
    );

    let (_, mine) = send(
        &f,
        Method::GET,
        "/management/v1/grants",
        &f.scientist,
        Value::Null,
    )
    .await;
    assert_eq!(mine["mine"][0]["id"], id.as_str(), "{mine}");

    // Lapse it, as time would.
    let table = iceberg::TableIdent::from_strs(["crm", "people"]).unwrap();
    f.app
        .state()
        .catalog
        .update_governance(
            &table,
            Box::new(|g| {
                for grant in &mut g.grants {
                    grant.expires_at = Some(chrono::Utc::now() - chrono::Duration::seconds(1));
                }
                Ok(())
            }),
        )
        .await
        .unwrap();
    let (status, _) = send(&f, Method::GET, TABLE, &f.scientist, Value::Null).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an expired grant opens nothing"
    );
}

/// A grant is data. Without a permit that reads it, it grants nothing.
#[tokio::test]
async fn a_grant_no_permit_reads_grants_nothing() {
    let policies = POLICIES.split("@mask_label").next().unwrap().to_string();
    let f = fixture_with(&policies).await;
    let id = request(&f, &f.scientist, 7).await;
    let (status, _) = decide(&f, &f.steward, &id, "approve").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&f, Method::GET, TABLE, &f.scientist, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Separation of duties. An owner's own request needs another owner.
#[tokio::test]
async fn nobody_approves_their_own_request() {
    let f = fixture().await;
    let id = request(&f, &f.steward, 7).await;
    let (status, body) = decide(&f, &f.steward, &id, "approve").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, _) = decide(&f, &f.admin, &id, "approve").await;
    assert_eq!(status, StatusCode::OK);
}

/// Requesting is no existence oracle: a table that does not exist, or that
/// belongs to nobody the caller can see, answers exactly like a real one.
#[tokio::test]
async fn a_request_for_a_missing_table_answers_like_a_real_one() {
    let f = fixture().await;
    let body = json!({ "purpose": "model-training", "days": 7 });
    let (real, real_body) = send(&f, Method::POST, GRANTS, &f.scientist, body.clone()).await;
    let (fake, fake_body) = send(
        &f,
        Method::POST,
        "/management/v1/namespaces/hr/tables/salaries/grants",
        &f.scientist,
        body,
    )
    .await;
    assert_eq!((real, fake), (StatusCode::ACCEPTED, StatusCode::ACCEPTED));
    let keys = |v: &Value| {
        let mut k: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&real_body), keys(&fake_body));
    assert_eq!(real_body["state"], fake_body["state"]);

    let (_, mine) = send(
        &f,
        Method::GET,
        "/management/v1/grants",
        &f.scientist,
        Value::Null,
    )
    .await;
    assert_eq!(
        mine["mine"],
        json!([]),
        "silence until an owner says yes: {mine}"
    );
}

/// A grant is for the purpose it was approved for, and only that.
#[tokio::test]
async fn a_grant_holds_only_for_its_purpose() {
    let f = fixture().await;
    let (status, body) = send_as(
        &f,
        Method::POST,
        GRANTS,
        &f.multi,
        Some("model-training"),
        json!({ "purpose": "model-training", "days": 7 }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id = body["id"].as_str().unwrap().to_string();
    assert_eq!(
        decide(&f, &f.steward, &id, "approve").await.0,
        StatusCode::OK
    );

    let read = |purpose| send_as(&f, Method::GET, TABLE, &f.multi, Some(purpose), Value::Null);
    assert_eq!(read("model-training").await.0, StatusCode::OK);
    assert_eq!(read("analytics").await.0, StatusCode::NOT_FOUND);
}

/// Only an owner (`Manage` on the table) sees and decides requests.
#[tokio::test]
async fn only_an_owner_sees_and_decides_requests() {
    let f = fixture().await;
    let id = request(&f, &f.scientist, 7).await;
    let (_, inbox) = send(
        &f,
        Method::GET,
        "/management/v1/grants",
        &f.analyst,
        Value::Null,
    )
    .await;
    assert_eq!(inbox["review"], json!([]), "{inbox}");
    let (status, _) = decide(&f, &f.analyst, &id, "approve").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(&f, Method::GET, GRANTS, &f.analyst, Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A revoked grant stops at once; a decided request cannot be decided again.
#[tokio::test]
async fn a_revoked_grant_stops_at_once() {
    let f = fixture().await;
    let id = request(&f, &f.scientist, 7).await;
    assert_eq!(
        decide(&f, &f.steward, &id, "approve").await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&f, Method::GET, TABLE, &f.scientist, Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        decide(&f, &f.steward, &id, "revoke").await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&f, Method::GET, TABLE, &f.scientist, Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        decide(&f, &f.steward, &id, "approve").await.0,
        StatusCode::CONFLICT
    );
}

/// A request must name a purpose the credential attests and a bounded term.
#[tokio::test]
async fn a_request_needs_an_attested_purpose_and_a_bounded_term() {
    let f = fixture().await;
    let ask = |purpose: &str, days: u32| {
        send(
            &f,
            Method::POST,
            GRANTS,
            &f.scientist,
            json!({ "purpose": purpose, "days": days }),
        )
    };
    assert_eq!(ask("analytics", 7).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(ask("model-training", 0).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(ask("model-training", 91).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(ask("model-training", 90).await.0, StatusCode::ACCEPTED);
    let (status, _) = send(
        &f,
        Method::POST,
        GRANTS,
        &f.scientist,
        json!({ "purpose": "model-training", "days": 7, "reason": "x".repeat(513) }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a reason is bounded");
}

/// A caller in another tenant gets the answer everyone gets, and nothing is
/// stored on a table it does not share a tenant with.
#[tokio::test]
async fn a_request_from_another_tenant_stores_nothing() {
    let f = fixture().await;
    let (status, _) = send(
        &f,
        Method::POST,
        GRANTS,
        &f.outsider,
        json!({ "purpose": "model-training", "days": 7 }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, list) = send(&f, Method::GET, GRANTS, &f.steward, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list, json!([]), "nothing stored across tenants");
}

/// A grant is for Read. A sloppy permit that reads `context.grant` for every
/// action still cannot turn one into a write.
#[tokio::test]
async fn a_grant_never_reaches_a_write() {
    let f = fixture_with(&format!(
        "{}\npermit(principal, action, resource) when {{ context has grant }};",
        POLICIES
    ))
    .await;
    let id = request(&f, &f.scientist, 7).await;
    assert_eq!(
        decide(&f, &f.steward, &id, "approve").await.0,
        StatusCode::OK
    );
    let (status, _) = send(
        &f,
        Method::POST,
        TABLE,
        &f.scientist,
        json!({ "requirements": [], "updates": [
            { "action": "set-properties", "updates": { "owner": "me" } }
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// Whether a caller owns a table may turn on where the request comes from, so
/// the inbox asks with the request it was given.
#[tokio::test]
async fn an_owner_by_address_sees_what_it_may_decide() {
    let policies = POLICIES.replace(
        "Rustberg::Action::\"Manage\"],\n       resource) when { resource.tenant == principal.tenant };",
        "Rustberg::Action::\"Manage\"],\n       resource) when { resource.tenant == principal.tenant && \
         context has source_ip && context.source_ip.isInRange(ip(\"10.0.0.0/8\")) };",
    );
    assert_ne!(policies, POLICIES);
    let f = fixture_with(&policies).await;
    let id = request(&f, &f.scientist, 7).await;

    for (address, owns) in [([10, 0, 0, 5], true), ([203, 0, 113, 9], false)] {
        let request = Request::builder()
            .uri("/management/v1/grants")
            .header("X-API-Key", &f.steward)
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                address, 4711,
            ))))
            .body(Body::empty())
            .unwrap();
        let response = f.app.clone().into_router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let inbox: Value = serde_json::from_slice(&bytes).unwrap();
        let review = inbox["review"].as_array().unwrap();
        assert_eq!(
            review.iter().any(|g| g["id"] == id.as_str()),
            owns,
            "{inbox}"
        );
    }
}

/// Approval takes a second person; taking a request back does not.
#[tokio::test]
async fn an_owner_may_withdraw_its_own_request() {
    let f = fixture().await;
    let id = request(&f, &f.steward, 7).await;
    let (status, grant) = decide(&f, &f.steward, &id, "deny").await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    assert_eq!(grant["state"], "denied");
}

/// A credential with several purposes has to say which, and the refusal has to
/// say so: "access denied" sends its owner to the wrong administrator.
#[tokio::test]
async fn a_caller_with_several_purposes_is_told_to_name_one() {
    let f = fixture().await;
    let (status, body) = send(&f, Method::GET, TABLE, &f.multi, Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("Rustberg-Purpose"), "{message}");
    assert!(message.contains("analytics"), "{message}");
}

//! A CloudEvent per table change, in the shape a maintenance daemon that reads
//! Lakekeeper's events already parses.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use rustberg::App;
use rustberg::auth::ApiKeyBuilder;
use rustberg::events::Events;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send(app: &App, method: Method, uri: &str, key: &str, body: Value) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-API-Key", key)
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    app.clone()
        .into_router()
        .oneshot(request)
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn every_table_change_is_one_event_and_a_staged_create_is_none() {
    let (key, secret) = ApiKeyBuilder::new("admin", "acme")
        .with_role("admin")
        .build();
    let (events, mut rx) = Events::channel("rustberg-test");
    let (app, _) = App::builder()
        .with_warehouse_location("memory://events")
        .with_default_tenant_id("acme")
        .with_api_keys(vec![key])
        .with_events(events)
        .build_with_api_keys()
        .await
        .unwrap();
    let schema = json!({ "type": "struct", "fields": [
        { "id": 1, "name": "id", "required": true, "type": "long" }]});

    assert_eq!(
        send(
            &app,
            Method::POST,
            "/v1/namespaces",
            &secret,
            json!({"namespace": ["sales"]})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/v1/namespaces/sales/tables",
            &secret,
            json!({"name": "orders", "schema": schema})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/v1/namespaces/sales/tables",
            &secret,
            json!({"name": "staged", "schema": schema, "stage-create": true})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(send(&app, Method::POST, "/v1/namespaces/sales/tables/orders", &secret, json!({
        "requirements": [], "updates": [{"action": "set-properties", "updates": {"owner": "crm"}}]
    })).await, StatusCode::OK);
    assert_eq!(
        send(
            &app,
            Method::DELETE,
            "/v1/namespaces/sales/tables/orders",
            &secret,
            json!({})
        )
        .await,
        StatusCode::NO_CONTENT
    );

    let mut kinds = Vec::new();
    while let Ok(event) = rx.try_recv() {
        assert_eq!(event["specversion"], "1.0");
        assert_eq!(event["namespace"], "sales");
        assert_eq!(event["name"], "orders");
        assert_eq!(event["tenant"], "acme");
        kinds.push(event["type"].as_str().unwrap().to_string());
    }
    assert_eq!(kinds, ["createTable", "updateTable", "dropTable"]);
}

//! What a host relies on when it stops an app: nothing half-done, nothing lost,
//! and nothing still held.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::routing::post;
use iceberg::spec::{NestedField, PrimitiveType, Schema, Type};
use iceberg::{NamespaceIdent, TableCreation, TableIdent};
use rustberg::App;
use rustberg::auth::Principal;
use rustberg::catalog::Session;
use rustberg::error::AppError;
use rustberg::events::{Events, EventsConfig};
use rustberg::location::url_from_path;

async fn open(dir: &std::path::Path) -> App {
    App::builder()
        .with_catalog_url(url_from_path(dir.join("catalog")))
        .with_warehouse_location(url_from_path(dir.join("warehouse")))
        .with_default_tenant_id("acme")
        .build()
        .await
        .expect("the catalog opens")
}

fn admin(app: &App) -> Session {
    app.as_principal(
        Principal::embedded("host", "acme")
            .with_roles(["admin"])
            .build(),
    )
}

fn namespace() -> NamespaceIdent {
    NamespaceIdent::new("sales".to_string())
}

fn creation(name: &str) -> TableCreation {
    let id = NestedField::required(1, "id", Type::Primitive(PrimitiveType::Long));
    TableCreation::builder()
        .name(name.to_string())
        .schema(
            Schema::builder()
                .with_fields([Arc::new(id)])
                .build()
                .unwrap(),
        )
        .build()
}

/// An embedded catalog is a locked file. A host that restarts its catalog must
/// not have to poll for the lock, nor restart its process.
#[tokio::test]
async fn a_shut_down_catalog_reopens_at_once_with_its_tables() {
    let dir = tempfile::tempdir().unwrap();
    let app = open(dir.path()).await;
    let session = admin(&app);
    session
        .create_namespace(&namespace(), HashMap::new())
        .await
        .unwrap();
    session
        .create_table(&namespace(), creation("orders"))
        .await
        .unwrap();

    // A router and a session are still alive: releasing the file must not wait
    // for the host to drop everything it holds. Repeated, because a lock that is
    // released late is released late only sometimes.
    let router = app.clone().into_router();
    app.shutdown().await;
    let table = TableIdent::new(namespace(), "orders".to_string());
    for _ in 0..50 {
        let reopened = open(dir.path()).await;
        assert!(admin(&reopened).table_exists(&table).await.unwrap());
        reopened.shutdown().await;
    }

    // What outlived the shutdown reaches nothing, though the file is open again.
    let reopened = open(dir.path()).await;
    let stray = NamespaceIdent::new("stray".to_string());
    let refused = session
        .create_namespace(&stray, HashMap::new())
        .await
        .unwrap_err();
    assert_eq!(refused.status_code().as_u16(), 503, "{refused:?}");
    assert!(!admin(&reopened).namespace_exists(&stray).await.unwrap());
    drop(router);
}

#[tokio::test]
async fn a_call_after_shutdown_says_so_and_a_second_shutdown_is_fine() {
    let dir = tempfile::tempdir().unwrap();
    let app = open(dir.path()).await;
    let session = admin(&app);
    app.shutdown().await;
    app.clone().shutdown().await;

    let refused = session
        .create_namespace(&namespace(), HashMap::new())
        .await
        .unwrap_err();
    assert!(
        matches!(refused, AppError::ServiceUnavailable(_)),
        "{refused:?}"
    );
}

/// The last changes before a restart are the ones a maintenance daemon would
/// otherwise never hear of.
#[tokio::test]
async fn queued_events_are_delivered_before_shutdown_returns() {
    let received = Arc::new(AtomicUsize::new(0));
    let counter = received.clone();
    let receiver = Router::new().route(
        "/events",
        post(move || {
            let counter = counter.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await });

    let events = Events::spawn(&EventsConfig {
        url,
        token_env: None,
        source: "test".to_string(),
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let app = App::builder()
        .with_warehouse_location(url_from_path(dir.path()))
        .with_default_tenant_id("acme")
        .with_events(events.clone())
        .build()
        .await
        .unwrap();
    let session = admin(&app);
    session
        .create_namespace(&namespace(), HashMap::new())
        .await
        .unwrap();
    for i in 0..8 {
        session
            .create_table(&namespace(), creation(&format!("t{i}")))
            .await
            .unwrap();
    }

    app.shutdown().await;
    assert_eq!(received.load(Ordering::SeqCst), 8);
    assert_eq!(events.dropped(), 0);
    server.abort();
}

/// Purging answers before the last file is gone, so shutting down has to finish
/// the job: the table that named the files no longer exists.
#[tokio::test]
async fn a_purge_is_finished_before_shutdown_returns() {
    let dir = tempfile::tempdir().unwrap();
    let app = open(dir.path()).await;
    let session = admin(&app);
    session
        .create_namespace(&namespace(), HashMap::new())
        .await
        .unwrap();
    session
        .create_table(&namespace(), creation("orders"))
        .await
        .unwrap();
    let table = TableIdent::new(namespace(), "orders".to_string());
    session.drop_table(&table, true).await.unwrap();
    app.shutdown().await;

    let metadata = dir.path().join("warehouse/sales/orders/metadata");
    let left = std::fs::read_dir(metadata).map_or(0, |files| files.count());
    assert_eq!(left, 0);
}

/// A receiver that takes the connection and never answers must not keep the
/// process, or the catalog file, alive.
#[tokio::test]
async fn shutdown_returns_although_the_event_receiver_hangs() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let held = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            open.push(socket);
        }
    });
    let events = Events::spawn(&EventsConfig {
        url,
        token_env: None,
        source: "test".to_string(),
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let app = App::builder()
        .with_catalog_url(url_from_path(dir.path().join("catalog")))
        .with_warehouse_location(url_from_path(dir.path().join("warehouse")))
        .with_default_tenant_id("acme")
        .with_events(events)
        .build()
        .await
        .unwrap();
    let session = admin(&app);
    session
        .create_namespace(&namespace(), HashMap::new())
        .await
        .unwrap();
    session
        .create_table(&namespace(), creation("orders"))
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(20), app.shutdown())
        .await
        .expect("shutdown is bounded");
    open(dir.path()).await.shutdown().await;
    held.abort();
}

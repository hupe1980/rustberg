//! Readiness against an object store.
//!
//! A test binary of its own, because storage properties are set once per
//! process.
#![cfg(feature = "storage-s3")]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use axum::http::StatusCode;
use rustberg::catalog::file_io::set_storage_properties;
use rustberg::catalog::{CatalogStore, RedbCatalog};

/// A warehouse may be a whole bucket or a prefix in one. Both are healthy when
/// the store answers, unhealthy when it refuses, and never without asking it.
#[tokio::test]
async fn a_bucket_root_and_a_prefix_are_probed_alike() {
    let answer = Arc::new(AtomicU16::new(404));
    let asked = Arc::new(AtomicUsize::new(0));
    let store = axum::Router::new().fallback({
        let (answer, asked) = (answer.clone(), asked.clone());
        move || async move {
            asked.fetch_add(1, Ordering::SeqCst);
            StatusCode::from_u16(answer.load(Ordering::SeqCst)).unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, store).await });

    assert!(set_storage_properties(HashMap::from(
        [
            ("s3.endpoint", endpoint.as_str()),
            ("s3.region", "us-east-1"),
            ("s3.access-key-id", "test"),
            ("s3.secret-access-key", "test"),
            ("s3.path-style-access", "true"),
        ]
        .map(|(key, value)| (key.to_string(), value.to_string()))
    )));

    let dir = tempfile::tempdir().unwrap();
    for (n, warehouse) in ["s3://bucket", "s3://bucket/", "s3://bucket/wh"]
        .into_iter()
        .enumerate()
    {
        let catalog = RedbCatalog::open(dir.path().join(format!("{n}.redb")), warehouse)
            .await
            .unwrap();
        for (status, healthy) in [(404, true), (403, false)] {
            answer.store(status, Ordering::SeqCst);
            let before = asked.load(Ordering::SeqCst);
            let health = catalog.storage_health_check().await.unwrap();
            assert_eq!(
                health.healthy, healthy,
                "{warehouse} answering {status}: {health:?}"
            );
            assert!(
                asked.load(Ordering::SeqCst) > before,
                "{warehouse}: the store was not asked"
            );
        }
    }
}

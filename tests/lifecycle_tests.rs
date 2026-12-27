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

// ── A second process ────────────────────────────────────────────────────────
//
// A file lock and a half-written file are only real between processes, so these
// tests run this binary again as the other one.

const DIR: &str = "RUSTBERG_TEST_DIR";

/// Not a test: what the other process does. It opens the catalog, says how that
/// went, and holds it until its input ends or it is killed.
#[tokio::test]
#[ignore = "run by the tests below, as another process"]
async fn second_process() {
    let Ok(dir) = std::env::var(DIR) else { return };
    let opened = App::builder()
        .with_catalog_url(url_from_path(std::path::Path::new(&dir).join("catalog")))
        .with_warehouse_location(url_from_path(std::path::Path::new(&dir).join("warehouse")))
        .build()
        .await;
    match &opened {
        Ok(_) => println!("\nopened"),
        Err(e) => println!("\nrefused: {e:?}"),
    }
    let _ = std::io::stdin().read_line(&mut String::new());
}

fn spawn(dir: &std::path::Path) -> std::process::Child {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "second_process", "--ignored", "--nocapture"])
        .env(DIR, dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

/// Waits for the other process to say how opening went.
fn verdict(child: &mut std::process::Child) -> String {
    use std::io::BufRead;
    std::io::BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|line| line.unwrap())
        .find(|line| line.starts_with("opened") || line.starts_with("refused"))
        .expect("the other process answers")
}

fn files(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// The first start is when a host is most likely to be interrupted: a crash, an
/// impatient Ctrl-C, an init container out of memory. Killed from the moment the
/// first file appears, in steps that cover the whole creation.
#[tokio::test]
async fn a_catalog_whose_creation_was_killed_opens() {
    for step in 0..24u64 {
        let dir = tempfile::tempdir().unwrap();
        let catalog = dir.path().join("catalog");
        let mut child = spawn(dir.path());
        while files(&catalog).is_empty() {
            assert!(child.try_wait().unwrap().is_none(), "it never started");
            std::hint::spin_loop();
        }
        std::thread::sleep(Duration::from_micros(step * 500));
        child.kill().unwrap();
        child.wait().unwrap();

        let app = open(dir.path()).await;
        assert_eq!(files(&catalog), ["catalog.redb"], "nothing is left behind");
        app.shutdown().await;
    }
}

/// Connections outlive a server that was told to stop, and each holds the app.
/// The other process does not have to wait for them.
#[tokio::test]
async fn another_process_opens_a_catalog_that_was_shut_down() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let app = open(dir.path()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = app.clone().into_router();
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
    connection
        .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    assert!(connection.read(&mut [0; 1024]).await.unwrap() > 0);
    server.abort();

    let mut early = spawn(dir.path());
    let refused = verdict(&mut early);
    assert!(refused.starts_with("refused"), "{refused}");
    early.wait().unwrap();

    app.shutdown().await;
    let mut next = spawn(dir.path());
    assert_eq!(verdict(&mut next), "opened");
    next.kill().unwrap();
    next.wait().unwrap();
    drop(connection);
}

/// Several first starts at once: one owns the catalog, the others are told it
/// is in use, and nobody's catalog is replaced under them.
#[tokio::test]
async fn processes_creating_one_catalog_leave_one_owner() {
    for _ in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let mut children: Vec<_> = (0..4).map(|_| spawn(dir.path())).collect();
        let mut owners = 0;
        for child in &mut children {
            let said = verdict(child);
            owners += usize::from(said == "opened");
            assert!(said == "opened" || said.contains("CatalogInUse"), "{said}");
        }
        assert_eq!(owners, 1);
        assert_eq!(files(&dir.path().join("catalog")), ["catalog.redb"]);
        for mut child in children {
            let _ = child.kill();
            child.wait().unwrap();
        }
    }
}

#[tokio::test]
async fn remains_of_a_killed_start_are_removed_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let catalog = dir.path().join("catalog");
    std::fs::create_dir_all(catalog.join(".catalog.redb-dir.unfinished")).unwrap();
    for name in [
        ".catalog.redb-a1b2c3.unfinished",
        ".catalog.redb-notes",
        ".other.redb-a1b2c3.unfinished",
        "catalog.redb.bak",
    ] {
        std::fs::write(catalog.join(name), name).unwrap();
    }

    open(dir.path()).await.shutdown().await;
    assert_eq!(
        files(&catalog),
        [
            ".catalog.redb-dir.unfinished",
            ".catalog.redb-notes",
            ".other.redb-a1b2c3.unfinished",
            "catalog.redb",
            "catalog.redb.bak",
        ]
    );
}

/// A host that keeps a copy it can make again replaces a catalog it cannot
/// read. It must never do that to one that is only busy, or behind a permission.
#[tokio::test]
async fn an_open_error_says_whether_waiting_or_replacing_helps() {
    async fn refused(dir: &std::path::Path) -> AppError {
        let app = App::builder()
            .with_catalog_url(url_from_path(dir.join("catalog")))
            .with_warehouse_location(url_from_path(dir.join("warehouse")))
            .build()
            .await;
        app.err().expect("it does not open")
    }

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("catalog/catalog.redb");
    let app = open(dir.path()).await;
    let error = refused(dir.path()).await;
    assert!(matches!(error, AppError::CatalogInUse(_)), "{error:?}");
    app.shutdown().await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = |mode| {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        locked(0o000);
        // Root reads it regardless, and then there is nothing to refuse.
        if std::fs::File::open(&file).is_err() {
            let error = refused(dir.path()).await;
            assert!(matches!(error, AppError::Internal(_)), "{error:?}");
        }
        locked(0o600);
    }

    let good = std::fs::read(&file).unwrap();
    for bad in [
        b"not a catalog".to_vec(),
        good[..good.len() / 2].to_vec(),
        vec![0; 4096],
    ] {
        std::fs::write(&file, &bad).unwrap();
        let error = refused(dir.path()).await;
        assert!(matches!(error, AppError::CatalogUnreadable(_)), "{error:?}");
        assert!(std::fs::read(&file).unwrap() == bad, "it was changed");
    }

    std::fs::write(&file, &good).unwrap();
    open(dir.path()).await.shutdown().await;
}

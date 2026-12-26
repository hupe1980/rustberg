//! Trino against this catalog: a real Trino writing to a real S3, and the REST
//! calls Trino makes, asserted without it.
//!
//! The first needs Docker and is `#[ignore]`d so `cargo test` does not; CI and
//! `just test-trino` run it with `--include-ignored`.

use std::collections::HashMap;
use std::time::Duration;

use reqwest::Client;
use rustberg::server::ServerConfig;
use rustberg::{App, start_server};
use serde_json::{Value, json};
use testcontainers::core::wait::ExitWaitStrategy;
use testcontainers::core::{ContainerPort, Host, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use tokio::time::sleep;

/// How a container names the machine these tests run on.
const HOST: &str = "host.docker.internal";
const S3_KEY: &str = "rustberg-trino";
const S3_SECRET: &str = "rustberg-trino-secret";

struct Rustberg {
    port: u16,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Rustberg {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Rustberg {
    /// Without authentication: these tests are about the protocol.
    async fn start(warehouse: &str) -> Self {
        let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let router = App::builder()
            .with_catalog_url("memory://")
            .with_warehouse_location(warehouse)
            .with_open_access()
            .build()
            .await
            .expect("build app")
            .into_router();
        let config = ServerConfig {
            // Every interface: a container cannot reach the host's loopback.
            host: "0.0.0.0".to_string(),
            port,
            tls: None,
            shutdown_delay: Duration::ZERO,
        };
        let server = tokio::spawn(async move {
            start_server(router, config).await.expect("serve");
        });

        let this = Self { port, server };
        for _ in 0..100 {
            if Client::new().get(this.url("/health")).send().await.is_ok() {
                return this;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("Rustberg did not start");
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    /// Sends one request and returns its body, which must be a success.
    async fn call(&self, request: reqwest::RequestBuilder) -> Value {
        let response = request.send().await.expect("request");
        let status = response.status();
        let body = response.text().await.unwrap();
        assert!(status.is_success(), "{status}: {body}");
        serde_json::from_str(&body).expect("JSON")
    }

    async fn get(&self, path: &str) -> Value {
        self.call(Client::new().get(self.url(path))).await
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        self.call(Client::new().post(self.url(path)).json(&body))
            .await
    }
}

/// Runs a statement to its end and returns its rows.
async fn trino(url: &str, sql: &str) -> Result<Vec<Value>, String> {
    let client = Client::new();
    let mut page: Value = client
        .post(format!("{url}/v1/statement"))
        .header("X-Trino-User", "test")
        .body(sql.to_string())
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;

    let mut rows = Vec::new();
    loop {
        if let Some(error) = page.get("error") {
            return Err(error["message"].to_string());
        }
        if let Some(data) = page["data"].as_array() {
            rows.extend(data.iter().cloned());
        }
        let Some(next) = page["nextUri"].as_str().map(str::to_string) else {
            return Ok(rows);
        };
        sleep(Duration::from_millis(50)).await;
        page = client
            .get(next)
            .header("X-Trino-User", "test")
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
    }
}

/// Trino creates a schema and a table through the catalog, writes to it twice
/// and reads it back; the catalog then holds the table Trino described.
#[tokio::test]
#[ignore = "requires Docker"]
async fn trino_creates_writes_and_reads_a_table() {
    let s3 = GenericImage::new("rustfs/rustfs", "1.0.6")
        .with_exposed_port(ContainerPort::Tcp(9000))
        .with_env_var("RUSTFS_ACCESS_KEY", S3_KEY)
        .with_env_var("RUSTFS_SECRET_KEY", S3_SECRET)
        .with_cmd(["/data"])
        .start()
        .await
        .expect("start the S3");
    let s3_port = s3.get_host_port_ipv4(9000).await.unwrap();

    // Waits for the exit, and retries inside: the S3 takes a moment to listen.
    let bucket = GenericImage::new("amazon/aws-cli", "2.27.0")
        .with_entrypoint("sh")
        .with_wait_for(WaitFor::Exit(ExitWaitStrategy::new().with_exit_code(0)))
        .with_host(HOST, Host::HostGateway)
        .with_env_var("AWS_ACCESS_KEY_ID", S3_KEY)
        .with_env_var("AWS_SECRET_ACCESS_KEY", S3_SECRET)
        .with_env_var("AWS_REGION", "us-east-1")
        .with_cmd([
            "-c".to_string(),
            format!(
                "for i in $(seq 30); do aws --endpoint-url http://{HOST}:{s3_port} \
                 s3 mb s3://warehouse && exit 0; sleep 1; done; exit 1"
            ),
        ])
        .start()
        .await
        .expect("create the bucket");
    drop(bucket);

    // Process-wide and set once, which is why one test holds the whole story.
    assert!(rustberg::catalog::file_io::set_storage_properties(
        HashMap::from(
            [
                ("s3.endpoint", format!("http://127.0.0.1:{s3_port}")),
                ("s3.path-style-access", "true".to_string()),
                ("s3.region", "us-east-1".to_string()),
                ("s3.access-key-id", S3_KEY.to_string()),
                ("s3.secret-access-key", S3_SECRET.to_string()),
            ]
            .map(|(k, v)| (k.to_string(), v))
        )
    ));
    let catalog = Rustberg::start("s3://warehouse/").await;

    let engine = GenericImage::new("trinodb/trino", "484")
        .with_exposed_port(ContainerPort::Tcp(8080))
        .with_wait_for(WaitFor::healthcheck())
        .with_host(HOST, Host::HostGateway)
        .with_env_var("CATALOG_MANAGEMENT", "dynamic")
        .with_startup_timeout(Duration::from_secs(180))
        .start()
        .await
        .expect("start Trino");
    let url = format!(
        "http://127.0.0.1:{}",
        engine.get_host_port_ipv4(8080).await.unwrap()
    );
    let run = async |sql: &str| {
        trino(&url, sql)
            .await
            .unwrap_or_else(|e| panic!("{sql}\n{e}"))
    };

    run(&format!(
        r#"CREATE CATALOG lake USING iceberg WITH (
            "iceberg.catalog.type" = 'rest',
            "iceberg.rest-catalog.uri" = 'http://{HOST}:{}',
            "fs.s3.enabled" = 'true',
            "s3.endpoint" = 'http://{HOST}:{s3_port}',
            "s3.path-style-access" = 'true',
            "s3.region" = 'us-east-1',
            "s3.aws-access-key" = '{S3_KEY}',
            "s3.aws-secret-key" = '{S3_SECRET}')"#,
        catalog.port
    ))
    .await;
    run("CREATE SCHEMA lake.analytics").await;
    run("CREATE TABLE lake.analytics.events (id BIGINT, name VARCHAR)").await;
    run("INSERT INTO lake.analytics.events VALUES (1, 'view'), (2, 'click')").await;
    run("INSERT INTO lake.analytics.events VALUES (3, 'buy')").await;
    assert_eq!(
        run("SELECT id, name FROM lake.analytics.events ORDER BY id").await,
        [json!([1, "view"]), json!([2, "click"]), json!([3, "buy"])]
    );

    let table = catalog.get("/v1/namespaces/analytics/tables/events").await;
    let fields: Vec<&str> = table["metadata"]["schemas"][0]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field["name"].as_str().unwrap())
        .collect();
    assert_eq!(fields, ["id", "name"]);
}

fn a_table(name: &str) -> Value {
    json!({
        "name": name,
        "schema": {
            "type": "struct",
            "fields": [
                {"id": 1, "name": "id", "type": "long", "required": true},
                {"id": 2, "name": "name", "type": "string", "required": false}
            ]
        }
    })
}

/// The calls Trino makes, in its order: config, namespace, create, load.
#[tokio::test]
async fn trino_metadata_operations() {
    let warehouse = tempfile::tempdir().unwrap();
    let catalog = Rustberg::start(&rustberg::location::url_from_path(warehouse.path())).await;

    let config = catalog.get("/v1/config").await;
    assert!(config["defaults"].is_object(), "{config}");
    assert!(config["overrides"].is_object(), "{config}");

    catalog
        .post("/v1/namespaces", json!({"namespace": ["trino_test"]}))
        .await;
    let created = catalog
        .post("/v1/namespaces/trino_test/tables", a_table("test_table"))
        .await;
    let loaded = catalog
        .get("/v1/namespaces/trino_test/tables/test_table")
        .await;
    assert!(loaded["metadata"]["table-uuid"].is_string(), "{loaded}");
    assert_eq!(
        loaded["metadata"]["table-uuid"],
        created["metadata"]["table-uuid"]
    );
}

/// Workers creating different tables at once all succeed, and all are listed.
#[tokio::test]
async fn trino_concurrent_operations() {
    let warehouse = tempfile::tempdir().unwrap();
    let catalog = Rustberg::start(&rustberg::location::url_from_path(warehouse.path())).await;
    catalog
        .post("/v1/namespaces", json!({"namespace": ["concurrent"]}))
        .await;

    let creates = (0..5).map(|i| {
        catalog.post(
            "/v1/namespaces/concurrent/tables",
            a_table(&format!("table_{i}")),
        )
    });
    futures::future::join_all(creates).await;

    let listed = catalog.get("/v1/namespaces/concurrent/tables").await;
    let mut names: Vec<&str> = listed["identifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|table| table["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["table_0", "table_1", "table_2", "table_3", "table_4"]
    );
}

//! `GET /metrics`, in the Prometheus text format.
//!
//! | Metric | Type | Labels |
//! |---|---|---|
//! | `rustberg_info` | gauge | `version` |
//! | `rustberg_requests_total` | counter | `method`, `route`, `status` |
//! | `rustberg_request_duration_seconds` | histogram | `method`, `route` |
//! | `rustberg_catalog_operations_total` | counter | `operation`, `result` |
//!
//! Every request is counted in one place, [`track_requests`], outside every
//! other layer: a request the authenticator, the rate limiter or the timeout
//! answered is a request like any other. A refused credential is therefore
//! `status="401"` and a rate-limited caller `status="429"`, not a second counter
//! that has to be kept in step with the first.
//!
//! `/metrics` carries no credential, so no label may say anything about the
//! catalog's contents or grow with what a client sends: `route` is the matched
//! template (`/v1/namespaces/{namespace}`), never the path, and an unknown path
//! or method is one series.

use axum::extract::{MatchedPath, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Router, routing::get};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::app::AppState;

// ============================================================================
// Registry
// ============================================================================

/// Thread-safe counter for a single metric.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    /// Increments the counter by 1.
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the current value.
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Upper bounds of the latency buckets, in seconds. The last is the request
/// timeout, so `+Inf` beyond it is a request that should not exist.
const BUCKETS: [f64; 12] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0, 2.5, 10.0, 30.0,
];

/// What one route has answered to one method.
#[derive(Debug, Default)]
struct RouteStats {
    by_status: BTreeMap<u16, u64>,
    /// Requests per bucket, not cumulative; the last is everything slower.
    buckets: [u64; BUCKETS.len() + 1],
    seconds: f64,
}

/// The counters behind `/metrics`.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    /// By route template, then method. Bounded: both are drawn from fixed sets.
    requests: Mutex<BTreeMap<String, BTreeMap<&'static str, RouteStats>>>,

    pub catalog_list_namespaces: Counter,
    pub catalog_create_namespace: Counter,
    pub catalog_delete_namespace: Counter,
    pub catalog_list_tables: Counter,
    pub catalog_create_table: Counter,
    pub catalog_load_table: Counter,
    /// Loads answered `304 Not Modified` because the client's `If-None-Match`
    /// already named the current metadata version. The ratio of this to
    /// `catalog_load_table` is how much conditional loading is actually saving.
    pub catalog_load_table_not_modified: Counter,
    pub catalog_commit_table: Counter,
    pub catalog_delete_table: Counter,
    pub catalog_register_table: Counter,
    pub catalog_rename_table: Counter,
}

impl MetricsRegistry {
    /// Creates a new metrics registry with all counters initialized to 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one answered request.
    fn record(&self, method: &Method, route: &str, status: StatusCode, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();
        let bucket = BUCKETS
            .iter()
            .position(|bound| seconds <= *bound)
            .unwrap_or(BUCKETS.len());

        let mut requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        if !requests.contains_key(route) {
            requests.insert(route.to_string(), BTreeMap::new());
        }
        let stats = requests
            .get_mut(route)
            .expect("inserted above")
            .entry(method_label(method))
            .or_default();
        *stats.by_status.entry(status.as_u16()).or_default() += 1;
        stats.buckets[bucket] += 1;
        stats.seconds += seconds;
    }

    /// The whole registry in the Prometheus text format.
    pub fn render(&self) -> String {
        // Writing to a `String` cannot fail, so the results are discarded.
        let mut out = format!(
            "# HELP rustberg_info Service information\n\
             # TYPE rustberg_info gauge\n\
             rustberg_info{{version=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION")
        );

        {
            let requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);

            out.push_str(
                "\n# HELP rustberg_requests_total HTTP requests answered\n\
                 # TYPE rustberg_requests_total counter\n",
            );
            for (route, methods) in requests.iter() {
                for (method, stats) in methods {
                    for (status, count) in &stats.by_status {
                        let _ = writeln!(
                            out,
                            "rustberg_requests_total{{method=\"{method}\",route=\"{route}\",status=\"{status}\"}} {count}"
                        );
                    }
                }
            }

            out.push_str(
                "\n# HELP rustberg_request_duration_seconds Time until the response headers were ready\n\
                 # TYPE rustberg_request_duration_seconds histogram\n",
            );
            for (route, methods) in requests.iter() {
                for (method, stats) in methods {
                    let labels = format!("method=\"{method}\",route=\"{route}\"");
                    let mut total = 0;
                    for (bound, count) in BUCKETS.iter().zip(&stats.buckets) {
                        total += count;
                        let _ = writeln!(
                            out,
                            "rustberg_request_duration_seconds_bucket{{{labels},le=\"{bound}\"}} {total}"
                        );
                    }
                    total += stats.buckets[BUCKETS.len()];
                    let _ = writeln!(
                        out,
                        "rustberg_request_duration_seconds_bucket{{{labels},le=\"+Inf\"}} {total}\n\
                         rustberg_request_duration_seconds_sum{{{labels}}} {}\n\
                         rustberg_request_duration_seconds_count{{{labels}}} {total}",
                        stats.seconds
                    );
                }
            }
        }

        out.push_str(
            "\n# HELP rustberg_catalog_operations_total Catalog operations that succeeded\n\
             # TYPE rustberg_catalog_operations_total counter\n",
        );
        for (operation, result, counter) in [
            ("list_namespaces", "success", &self.catalog_list_namespaces),
            (
                "create_namespace",
                "success",
                &self.catalog_create_namespace,
            ),
            (
                "delete_namespace",
                "success",
                &self.catalog_delete_namespace,
            ),
            ("list_tables", "success", &self.catalog_list_tables),
            ("create_table", "success", &self.catalog_create_table),
            ("load_table", "success", &self.catalog_load_table),
            (
                "load_table",
                "not_modified",
                &self.catalog_load_table_not_modified,
            ),
            ("commit_table", "success", &self.catalog_commit_table),
            ("delete_table", "success", &self.catalog_delete_table),
            ("register_table", "success", &self.catalog_register_table),
            ("rename_table", "success", &self.catalog_rename_table),
        ] {
            let _ = writeln!(
                out,
                "rustberg_catalog_operations_total{{operation=\"{operation}\",result=\"{result}\"}} {}",
                counter.get()
            );
        }
        out
    }
}

/// A method is whatever token the client sent, so only the known ones are named.
fn method_label(method: &Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        _ => "other",
    }
}

// ============================================================================
// Middleware and handler
// ============================================================================

/// Counts and times every request. Belongs outermost, applied with
/// `Router::layer` (which runs after routing, so the route template is known).
pub async fn track_requests(
    State(metrics): State<Arc<MetricsRegistry>>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    let route = request.extensions().get::<MatchedPath>().cloned();

    let response = next.run(request).await;

    let route = route.as_ref().map_or("unmatched", MatchedPath::as_str);
    metrics.record(&method, route, response.status(), started.elapsed());
    response
}

/// Answers `GET /metrics`.
pub async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut out = state.metrics.render();
    let lost = [
        (
            "rustberg_audit_records_lost_total",
            "Audit records the sink did not take",
            state.auditor.dropped(),
        ),
        (
            "rustberg_events_dropped_total",
            "Table events that were not delivered",
            state.events.as_ref().map_or(0, |events| events.dropped()),
        ),
    ];
    for (name, help, count) in lost {
        let _ = write!(
            out,
            "\n# HELP {name} {help}\n# TYPE {name} counter\n{name} {count}\n"
        );
    }
    (
        StatusCode::OK,
        [("Content-Type", "text/plain; version=0.0.4")],
        out,
    )
}

/// Creates the metrics routes.
pub fn create_routes(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::middleware::from_fn_with_state;
    use tower::ServiceExt;

    /// A router shaped like the real one: a nested route, and a refusal by a
    /// layer beneath the counting one.
    async fn answered(requests: &[(&str, &str)]) -> String {
        let metrics = Arc::new(MetricsRegistry::new());
        let nested = Router::new().route("/tables/{table}", get(|| async { "ok" }));
        let app = Router::new()
            .route("/refused", get(|| async { StatusCode::UNAUTHORIZED }))
            .nest("/v1", nested)
            .layer(from_fn_with_state(metrics.clone(), track_requests));
        for (method, uri) in requests {
            let request = Request::builder()
                .method(*method)
                .uri(*uri)
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request).await.unwrap();
        }
        metrics.render()
    }

    #[tokio::test]
    async fn a_request_is_counted_by_method_route_template_and_status() {
        let text = answered(&[
            ("GET", "/v1/tables/payroll"),
            ("GET", "/v1/tables/orders"),
            ("GET", "/refused"),
        ])
        .await;

        assert!(
            text.contains(
                r#"rustberg_requests_total{method="GET",route="/v1/tables/{table}",status="200"} 2"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"rustberg_requests_total{method="GET",route="/refused",status="401"} 1"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"rustberg_request_duration_seconds_count{method="GET",route="/v1/tables/{table}"} 2"#
            ),
            "{text}"
        );
        // The endpoint is public: a table's name must not reach it.
        assert!(!text.contains("payroll"), "{text}");
    }

    /// Paths and methods a client invents must not each become a series.
    #[tokio::test]
    async fn invented_paths_and_methods_share_one_series() {
        let text = answered(&[("BREW", "/a"), ("STEEP", "/b"), ("POUR", "/c")]).await;
        assert!(
            text.contains(
                r#"rustberg_requests_total{method="other",route="unmatched",status="404"} 3"#
            ),
            "{text}"
        );
    }

    #[test]
    fn buckets_are_cumulative_and_end_at_the_count() {
        let metrics = MetricsRegistry::new();
        for millis in [1, 40, 60_000] {
            metrics.record(
                &Method::GET,
                "/x",
                StatusCode::OK,
                Duration::from_millis(millis),
            );
        }
        let text = metrics.render();
        for (bound, count) in [("0.001", 1), ("0.05", 2), ("30", 2), ("+Inf", 3)] {
            let line = format!(
                "rustberg_request_duration_seconds_bucket{{method=\"GET\",route=\"/x\",le=\"{bound}\"}} {count}\n"
            );
            assert!(text.contains(&line), "missing {line}in:\n{text}");
        }
    }

    #[test]
    fn catalog_operations_are_rendered() {
        let metrics = MetricsRegistry::new();
        metrics.catalog_load_table.inc();
        assert!(metrics.render().contains(
            r#"rustberg_catalog_operations_total{operation="load_table",result="success"} 1"#
        ));
    }
}

//! `/health`, `/ready` and `/metrics`, and the harness that measures the
//! numbers this project claims.
//!
//! - [`health`] — liveness (is the process running?) and readiness (can it reach
//!   its catalog and its storage?), which are different questions.
//! - [`metrics`] — requests by method, route and status, their latency, and
//!   catalog operations, in Prometheus text format.
//! - [`perf`] — the measurements behind `rustberg bench` and the performance gate.

pub mod health;
pub mod metrics;
pub mod perf;

pub use health::{HealthStatus, ReadinessStatus, create_routes as create_health_routes};
pub use metrics::{MetricsRegistry, track_requests};

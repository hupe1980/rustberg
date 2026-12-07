//! Rustberg's own administration API, served under `/management/v1`.
//!
//! Kept apart from `/v1` because that namespace is the Iceberg REST API and
//! `GET /v1/config` claims to describe it completely. Administration is not part
//! of that contract, and mixing the two would either advertise paths no Iceberg
//! client can interpret or leave undocumented routes inside a namespace that
//! says it has none.

pub mod explain;
mod grants;
pub mod impact;
mod labels;
mod policies;

use axum::Router;
use axum::routing::{get, post};

use crate::app::AppState;

/// Builds the management routes.
pub fn create_routes(app_state: AppState) -> Router {
    Router::new()
        .route(
            "/v1/policies",
            get(policies::get_policies).put(policies::update_policies),
        )
        .route("/v1/policies/history", get(policies::policy_history))
        .route("/v1/policies/impact", post(impact::impact))
        .route("/v1/policies/rollback", post(policies::rollback_policies))
        .route(
            "/v1/policies/revisions/{sequence}",
            get(policies::get_revision),
        )
        .route(
            "/v1/namespaces/{namespace}/tables/{table}/explain",
            get(explain::explain),
        )
        .route(
            "/v1/namespaces/{namespace}/tables/{table}/access",
            get(impact::access),
        )
        .route(
            "/v1/namespaces/{namespace}/tables/{table}/labels",
            get(labels::get_labels).put(labels::put_labels),
        )
        .route(
            "/v1/namespaces/{namespace}/tables/{table}/grants",
            get(grants::list).post(grants::ask),
        )
        .route(
            "/v1/namespaces/{namespace}/tables/{table}/grants/{grant}/approve",
            post(grants::approve),
        )
        .route(
            "/v1/namespaces/{namespace}/tables/{table}/grants/{grant}/deny",
            post(grants::deny),
        )
        .route(
            "/v1/namespaces/{namespace}/tables/{table}/grants/{grant}/revoke",
            post(grants::revoke),
        )
        .route("/v1/grants", get(grants::inbox))
        .with_state(app_state)
}

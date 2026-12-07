//! `GET|PUT /management/v1/namespaces/{namespace}/tables/{table}/labels`
//!
//! Reads and replaces a table's labels. `loadTable` serves them too; this is
//! where they are written after creation (`createTable` takes them at birth).
//!
//! A write is `Manage` on the table, not `Update`: labels decide what
//! `@mask_label` withholds, so a writer who could drop `classification=pii`
//! would unmask the column for every reader. It is recorded like every other
//! mutation, and is not a metadata commit: labels live beside the table, so a
//! write moves the `loadTable` ETag without a new metadata file.

use axum::Json as AxumJson;
use axum::extract::State;

use crate::app::AppState;
use crate::auth::{Action, AuthenticatedPrincipal, RequestFacts};
use crate::catalog::v1::extract::{Json, TablePath};
use crate::catalog::v1::guard::{self, Target};
use crate::error::Result;
use crate::labels::Labels;

/// `GET …/labels`: the labels on the fields the current schema has.
///
/// # Errors
///
/// The table's own `404`/`403` when the caller may not read it.
pub async fn get_labels(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    TablePath(table): TablePath,
) -> Result<AxumJson<Labels>> {
    let authorized = guard::authorize(
        &state,
        &principal,
        &request,
        table.namespace(),
        Target::Table(table.name()),
        Action::Read,
    )
    .await?;
    let loaded = state.catalog.load_table(&table).await?;
    Ok(AxumJson(
        authorized
            .labels
            .for_schema(loaded.metadata().current_schema()),
    ))
}

/// `PUT …/labels`: replaces every label on the table.
///
/// Field-ids are checked against the current schema. Labels on fields the
/// schema has dropped are not kept: a replacement says everything.
///
/// # Errors
///
/// `400` for a malformed set or a field-id the schema lacks; `403`/`404`
/// without `Manage` on the table; `501` on a mount, which keeps no labels.
pub async fn put_labels(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    TablePath(table): TablePath,
    Json(labels): Json<Labels>,
) -> Result<AxumJson<Labels>> {
    guard::authorize(
        &state,
        &principal,
        &request,
        table.namespace(),
        Target::Table(table.name()),
        Action::Manage,
    )
    .await?;
    let loaded = state.catalog.load_table(&table).await?;
    let labels = labels.validated(loaded.metadata().current_schema())?;
    let stored = state
        .catalog
        .update_governance(
            &table,
            Box::new(move |governance| {
                governance.labels = labels;
                Ok(())
            }),
        )
        .await?;
    Ok(AxumJson(stored.labels))
}

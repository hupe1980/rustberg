//! Committing tables, one or several: what the two HTTP endpoints and
//! [`Session`](crate::catalog::Session) share.
//!
//! [`authorize`] decides about every table before [`apply`] touches any, so a
//! transaction that names one forbidden table changes none of them. They are two
//! calls because the HTTP handlers look for an idempotent replay in between: a
//! replay must not answer a request that policy now refuses.

use std::collections::HashSet;

use iceberg::TableIdent;
use iceberg::table::Table;

use super::guard::{self, Authorized, Target};
use crate::app::AppState;
use crate::auth::{Action, Principal, RequestContext};
use crate::catalog::TableCommit;
use crate::error::{AppError, Result};
use crate::names::{validate_namespace, validate_table_name};

/// Authorizes every commit, in order.
///
/// One that makes a staged table real is a `Create`, as `createTable` is; any
/// other is an `Update`. The two cannot be traded for each other: a commit that
/// asserts the table does not exist is refused when it does.
pub(crate) async fn authorize(
    state: &AppState,
    principal: &Principal,
    facts: &RequestContext,
    commits: &[TableCommit],
) -> Result<Vec<Authorized>> {
    if commits.is_empty() {
        return Err(AppError::BadRequest(
            "A transaction must carry at least one table commit.".into(),
        ));
    }

    // Two entries for one table have no defined meaning: nothing says which
    // wins, or whether the second builds on the first.
    let mut named: HashSet<&TableIdent> = HashSet::with_capacity(commits.len());
    let mut authorized = Vec::with_capacity(commits.len());
    for commit in commits {
        let table = &commit.table;
        // A commit names its table in the body, so nothing has applied the name
        // rules yet, and those keep a Cedar entity id injective.
        validate_namespace(table.namespace())?;
        validate_table_name(table.name())?;
        if !named.insert(table) {
            return Err(AppError::BadRequest(format!(
                "Table '{table}' appears more than once in this transaction. List each table \
                 at most once, combining its updates into a single entry."
            )));
        }

        let action = if commit.creates() {
            Action::Create
        } else {
            Action::Update
        };
        authorized.push(
            guard::authorize(
                state,
                principal,
                facts,
                table.namespace(),
                Target::Table(table.name()),
                action,
            )
            .await?,
        );
    }
    Ok(authorized)
}

/// Commits what [`authorize`] allowed, all of it or none, and announces it.
pub(crate) async fn apply(
    state: &AppState,
    commits: Vec<TableCommit>,
    authorized: &[Authorized],
) -> Result<Vec<Table>> {
    let kinds: Vec<&'static str> = commits
        .iter()
        .map(|commit| {
            if commit.creates() {
                "createTable"
            } else {
                "updateTable"
            }
        })
        .collect();

    let several = commits.len() > 1;
    let tables =
        state
            .catalog
            .commit_tables_atomic(commits)
            .await
            .map_err(|e| match AppError::from(e) {
                AppError::CommitConflict(message) if several => AppError::CommitConflict(format!(
                    "{message}. The transaction was not applied — it is all or nothing."
                )),
                other => other,
            })?;

    for ((table, decision), kind) in tables.iter().zip(authorized).zip(kinds) {
        state.table_changed(
            kind,
            &decision.owner,
            table.identifier(),
            table.metadata_location(),
        );
    }
    Ok(tables)
}

/// A single-table commit with nothing in it is a mistake rather than a no-op.
/// Inside a transaction it is neither: an entry may only assert.
pub(crate) fn require_updates(commit: &TableCommit) -> Result<()> {
    if commit.updates.is_empty() {
        return Err(AppError::BadRequest(
            "A commit must carry at least one update. A request with none changes nothing, so \
             it is a mistake rather than a no-op."
                .into(),
        ));
    }
    Ok(())
}

//! The `snapshots` query parameter on `loadTable`.
//!
//! # Why a table load is allowed to omit snapshots
//!
//! Table metadata carries every snapshot the table has ever kept. On a table
//! written continuously that is the overwhelming majority of the document —
//! tens of thousands of entries, most of them expired and reachable from
//! nothing.
//!
//! A client that only needs to *plan a query* needs the snapshots its branches
//! and tags point at, and nothing else. So the spec lets it say so:
//!
//! ```text
//! GET …/tables/events?snapshots=refs   → only snapshots a ref points at
//! GET …/tables/events?snapshots=all    → every snapshot (the default)
//! ```
//!
//! The saving is not marginal. A table with 50 000 snapshots and a `main`
//! branch plus two tags returns three, and the response drops from megabytes to
//! kilobytes — on the hottest call in the API.
//!
//! # Why `all` is still the default
//!
//! Omitting the parameter must keep meaning what it has always meant. A client
//! that never learned about this parameter is asking for the whole document,
//! and time-travel and snapshot expiry both need history that no ref points at.
//! Pruning by default would silently break them.

use std::collections::HashSet;

use iceberg::spec::TableMetadata;
use serde::Deserialize;
use serde::ser::{Error as _, Serialize, Serializer};

use crate::error::{AppError, Result};

/// How much snapshot history a `loadTable` response should carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SnapshotScope {
    /// Every snapshot the table retains. The default, and what a client that
    /// omits the parameter has always received.
    #[default]
    All,
    /// Only snapshots reachable from a branch or tag.
    Refs,
}

impl SnapshotScope {
    /// The spelling used on the wire, also folded into the entity tag.
    pub fn as_str(&self) -> &'static str {
        match self {
            SnapshotScope::All => "all",
            SnapshotScope::Refs => "refs",
        }
    }
}

/// The `snapshots` query parameter, as the spec spells it.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct SnapshotsQuery {
    /// `all` or `refs`; absent means [`SnapshotScope::All`].
    pub snapshots: Option<String>,
}

impl SnapshotsQuery {
    /// Resolves the requested scope.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::BadRequest`] for a value that is neither `all` nor
    /// `refs`. An unrecognised value is not quietly treated as `all`: a client
    /// asking for a scope this server does not implement would receive the full
    /// document while believing it had asked for less, and would size its own
    /// buffers accordingly.
    pub fn scope(&self) -> Result<SnapshotScope> {
        match self.snapshots.as_deref() {
            None => Ok(SnapshotScope::All),
            Some(value) => match value.trim().to_ascii_lowercase().as_str() {
                "all" => Ok(SnapshotScope::All),
                "refs" => Ok(SnapshotScope::Refs),
                other => Err(AppError::BadRequest(format!(
                    "Unsupported value '{other}' for the 'snapshots' parameter. \
                     Use 'all' (every snapshot) or 'refs' (only snapshots a branch or tag \
                     points at)."
                ))),
            },
        }
    }
}

/// Table metadata as one response carries it: whole, or without the snapshots
/// `scope` leaves out.
///
/// The filter runs on the serialised document rather than through the metadata
/// builder. The builder makes a *new version* of a table: it moves
/// `last-updated-ms`, trims the snapshot log, and rejects a document whose log
/// is absent. This is one response's view of the version that exists.
#[derive(Debug, Clone)]
pub struct ScopedMetadata {
    metadata: TableMetadata,
    scope: SnapshotScope,
}

impl ScopedMetadata {
    /// `metadata`, showing the snapshots `scope` asks for.
    pub const fn new(metadata: TableMetadata, scope: SnapshotScope) -> Self {
        Self { metadata, scope }
    }
}

/// The whole document.
impl From<TableMetadata> for ScopedMetadata {
    fn from(metadata: TableMetadata) -> Self {
        Self::new(metadata, SnapshotScope::All)
    }
}

impl Serialize for ScopedMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if self.scope == SnapshotScope::All {
            return self.metadata.serialize(serializer);
        }

        let mut document = serde_json::to_value(&self.metadata).map_err(S::Error::custom)?;
        // The refs are read from the document because `TableMetadata` keeps the
        // map private; the current snapshot alone would drop every tag and every
        // other branch.
        let kept: HashSet<i64> = document["refs"]
            .as_object()
            .into_iter()
            .flat_map(|refs| refs.values())
            .filter_map(|reference| reference["snapshot-id"].as_i64())
            .chain(self.metadata.current_snapshot_id())
            .collect();
        if let Some(snapshots) = document
            .get_mut("snapshots")
            .and_then(serde_json::Value::as_array_mut)
        {
            snapshots.retain(|snapshot| {
                snapshot["snapshot-id"]
                    .as_i64()
                    .is_some_and(|id| kept.contains(&id))
            });
        }
        document.serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(value: Option<&str>) -> SnapshotsQuery {
        SnapshotsQuery {
            snapshots: value.map(str::to_string),
        }
    }

    /// A client that never learned about this parameter must keep getting the
    /// whole document.
    #[test]
    fn omitting_the_parameter_means_all() {
        assert_eq!(query(None).scope().unwrap(), SnapshotScope::All);
    }

    #[test]
    fn both_documented_values_parse() {
        assert_eq!(query(Some("all")).scope().unwrap(), SnapshotScope::All);
        assert_eq!(query(Some("refs")).scope().unwrap(), SnapshotScope::Refs);
    }

    #[test]
    fn parsing_is_case_and_whitespace_insensitive() {
        assert_eq!(query(Some("  REFS ")).scope().unwrap(), SnapshotScope::Refs);
    }

    /// Falling back to `all` would hand a client the full document while it
    /// believed it had asked for less.
    #[test]
    fn an_unknown_value_is_rejected_rather_than_defaulted() {
        let err = query(Some("some")).scope().unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert!(
            err.to_string().contains("refs"),
            "the message names the valid values"
        );
    }

    #[test]
    fn the_scope_has_a_stable_wire_spelling() {
        assert_eq!(SnapshotScope::All.as_str(), "all");
        assert_eq!(SnapshotScope::Refs.as_str(), "refs");
    }

    /// Three snapshots, one of them referenced only by a tag, and no
    /// `snapshot-log` — what a table written elsewhere may well look like.
    fn metadata() -> TableMetadata {
        let snapshot = |id: i64| {
            serde_json::json!({
                "snapshot-id": id,
                "sequence-number": id,
                "timestamp-ms": 1_700_000_000_000_i64 + id,
                "manifest-list": format!("s3://wh/t/snap-{id}.avro"),
                "schema-id": 0,
                "summary": { "operation": "append" },
            })
        };
        serde_json::from_value(serde_json::json!({
            "format-version": 2,
            "table-uuid": "9c12d441-03fe-4693-9a96-a0705ddf69c1",
            "location": "s3://wh/t",
            "last-sequence-number": 3,
            "last-updated-ms": 1_700_000_000_003_i64,
            "last-column-id": 1,
            "current-schema-id": 0,
            "schemas": [{ "type": "struct", "schema-id": 0, "fields": [
                { "id": 1, "name": "id", "required": true, "type": "long" }
            ]}],
            "partition-specs": [{ "spec-id": 0, "fields": [] }],
            "default-spec-id": 0,
            "last-partition-id": 999,
            "sort-orders": [{ "order-id": 0, "fields": [] }],
            "default-sort-order-id": 0,
            "current-snapshot-id": 3,
            "refs": {
                "main": { "snapshot-id": 3, "type": "branch" },
                "audit": { "snapshot-id": 1, "type": "tag" }
            },
            "snapshots": [snapshot(1), snapshot(2), snapshot(3)],
        }))
        .expect("metadata parses")
    }

    /// `refs` drops unreferenced snapshots and touches nothing else: this is one
    /// response's view of the document, not a new version of the table.
    #[test]
    fn refs_removes_only_unreferenced_snapshots() {
        let mut full = serde_json::to_value(metadata()).expect("serialises");
        let mut scoped = serde_json::to_value(ScopedMetadata::new(metadata(), SnapshotScope::Refs))
            .expect("serialises");

        let ids = |document: &mut serde_json::Value| {
            let mut ids: Vec<i64> = document["snapshots"]
                .take()
                .as_array()
                .expect("snapshots")
                .iter()
                .map(|s| s["snapshot-id"].as_i64().expect("id"))
                .collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(ids(&mut scoped), [1, 3]);
        assert_eq!(ids(&mut full), [1, 2, 3]);
        assert_eq!(scoped, full, "everything but the list is untouched");
    }
}

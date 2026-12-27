//! The commit an engine sends to make a staged table real.

use serde_json::{Value, json};

/// Every update that builds `staged`, a `stage-create` response, followed by
/// `more`. This is what the Java library, PyIceberg and DuckDB send: a commit
/// that creates a table describes all of it.
pub fn creating(staged: &Value, more: Vec<Value>) -> Value {
    let metadata = &staged["metadata"];
    let first = |list: &str| metadata[list][0].clone();
    let mut updates = vec![
        json!({"action": "assign-uuid", "uuid": metadata["table-uuid"]}),
        json!({"action": "upgrade-format-version", "format-version": metadata["format-version"]}),
        json!({"action": "add-schema", "schema": first("schemas"),
               "last-column-id": metadata["last-column-id"]}),
        json!({"action": "set-current-schema", "schema-id": -1}),
        json!({"action": "add-spec", "spec": first("partition-specs")}),
        json!({"action": "set-default-spec", "spec-id": -1}),
        json!({"action": "add-sort-order", "sort-order": first("sort-orders")}),
        json!({"action": "set-default-sort-order", "sort-order-id": -1}),
        json!({"action": "set-location", "location": metadata["location"]}),
        json!({"action": "set-properties",
               "updates": metadata.get("properties").cloned().unwrap_or_else(|| json!({}))}),
    ];
    updates.extend(more);
    json!({ "requirements": [{ "type": "assert-create" }], "updates": updates })
}

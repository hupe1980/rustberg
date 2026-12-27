//! The first metadata document of a table that a commit creates.
//!
//! A commit asserting that its table does not exist carries everything the table
//! consists of, including what a preceding `stage-create` returned. So staging
//! stores nothing, and a client that builds the document itself need not stage.
//!
//! The document is assembled from the first of each update, with the ids the
//! client sent. `TableMetadataBuilder::new` cannot be used: it numbers fields
//! afresh, and the data files already written name them by id.

use iceberg::spec::{
    FormatVersion, PartitionSpec, SchemaRef, SortOrder, TableMetadata, UnboundPartitionSpec,
};
use iceberg::{Error, ErrorKind, Result, TableIdent, TableUpdate};
use serde_json::json;

/// The id before the first partition field's, by specification.
const UNPARTITIONED: i32 = 999;

/// The location a commit gives the table it creates.
pub(super) fn location(updates: &[TableUpdate]) -> Option<&str> {
    updates.iter().find_map(|update| match update {
        TableUpdate::SetLocation { location } => Some(location.as_str()),
        _ => None,
    })
}

/// The document `updates` are applied to when they create `ident`.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] when they do not describe a table.
pub(super) fn document(
    ident: &TableIdent,
    location: String,
    updates: &[TableUpdate],
) -> Result<TableMetadata> {
    let mut uuid = None;
    let mut version = None;
    let mut schema: Option<SchemaRef> = None;
    let mut spec: Option<UnboundPartitionSpec> = None;
    let mut order: Option<SortOrder> = None;
    for update in updates {
        match update {
            TableUpdate::AssignUuid { uuid: assigned } => {
                uuid.get_or_insert(*assigned);
            }
            TableUpdate::UpgradeFormatVersion { format_version } => {
                version.get_or_insert(*format_version);
            }
            TableUpdate::AddSchema { schema: added } if schema.is_none() => {
                schema = Some(added.clone().into());
            }
            TableUpdate::AddSpec { spec: added } if spec.is_none() => spec = Some(added.clone()),
            TableUpdate::AddSortOrder { sort_order } if order.is_none() => {
                order = Some(sort_order.clone());
            }
            _ => {}
        }
    }

    let schema = schema.ok_or_else(|| {
        Error::new(
            ErrorKind::DataInvalid,
            format!(
                "The commit that creates {ident} carries no schema. A commit with \
                 'assert-create' must describe the whole table: send every update the table \
                 consists of, starting with what 'stage-create' returned."
            ),
        )
    })?;
    let spec = match spec {
        Some(spec) => PartitionSpec::builder(schema.clone())
            .with_spec_id(spec.spec_id().unwrap_or(0))
            .with_last_assigned_field_id(UNPARTITIONED)
            .add_unbound_fields(spec.fields().iter().cloned())?
            .build()?,
        None => PartitionSpec::unpartition_spec(),
    };
    let order = order.unwrap_or_else(SortOrder::unsorted_order);
    let version = version.unwrap_or(FormatVersion::V2);

    serde_json::from_value(json!({
        "format-version": version as u8,
        "table-uuid": uuid.unwrap_or_else(uuid::Uuid::now_v7),
        "location": location,
        "last-sequence-number": 0,
        "last-updated-ms": 0,
        "last-column-id": schema.highest_field_id(),
        "current-schema-id": schema.schema_id(),
        "schemas": [&schema],
        "default-spec-id": spec.spec_id(),
        "partition-specs": [&spec],
        "last-partition-id": spec.highest_field_id().unwrap_or(UNPARTITIONED),
        "default-sort-order-id": order.order_id,
        "sort-orders": [&order],
        "next-row-id": 0,
    }))
    .map_err(|e| {
        Error::new(
            ErrorKind::DataInvalid,
            format!("The commit that creates {ident} does not describe a valid table: {e}"),
        )
    })
}

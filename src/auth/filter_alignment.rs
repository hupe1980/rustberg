//! Detecting a row filter the catalog cannot enforce by itself.
//!
//! A catalog enforces a row filter by *not handing over files*. That is a real
//! boundary, against any engine, exactly when every column the filter names is a
//! partition column: another tenant's rows are then in other files.
//!
//! When the filter names any other column, permitted and forbidden rows share
//! Parquet row groups. The best a catalog can do is deliver the file with a
//! residual predicate, and enforcement is **cooperative**: it holds because the
//! engine applies the predicate.
//!
//! Both look identical in the policy file, so the warning fires at table load,
//! where the filter and the partition spec are both in hand. It names the table,
//! the columns, and which kind of enforcement the deployment has.
//!
//! Which columns a filter names is read from the same bound filter the plan prunes
//! by, by field id, so the grade and the files cannot mean two columns.

use std::collections::BTreeSet;

use iceberg::spec::{Schema, TableMetadata, Transform};

use crate::predicate::{ColumnHistory, Filter, ScanSchema};

/// How strongly a caller's restrictions hold on one table.
///
/// The one answer the header, the signing record, the load-time warning and the
/// administrator's what-if all read, so none of them can disagree with another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enforcement {
    /// No restriction applies to this caller on this table.
    None,
    /// Every restriction holds against any engine: each filter column is an
    /// identity partition of every spec a live file was written under, and no
    /// column is masked. A forbidden row is in no file the caller is handed.
    Architectural,
    /// The delivered files also hold what is restricted, and only a cooperating
    /// engine applying the residual and the projections withholds it.
    Cooperative {
        /// Filter columns that are not identity partitions of every live spec.
        columns: BTreeSet<String>,
        /// Whether a column mask applies — the file always holds the raw column.
        masked: bool,
    },
}

impl Enforcement {
    /// The grade's name, as the header, the audit record and the docs spell it.
    #[must_use]
    pub const fn grade(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Architectural => "architectural",
            Self::Cooperative { .. } => "cooperative",
        }
    }

    /// The `Rustberg-Enforcement` header value: an RFC 9651 structured-field
    /// Item, with the reasons as parameters —
    /// `cooperative;columns="region,ts";masked`.
    ///
    /// Column names are serialized as an sf-string when they are printable
    /// ASCII and as a Display String (`%"…"`) otherwise, so any column name a
    /// table may have produces a valid header value.
    #[must_use]
    pub fn header_value(&self) -> String {
        match self {
            Self::Cooperative { columns, masked } => {
                let mut value = String::from("cooperative");
                if !columns.is_empty() {
                    let joined = columns.iter().cloned().collect::<Vec<_>>().join(",");
                    value.push_str(";columns=");
                    value.push_str(&structured_string(&joined));
                }
                if *masked {
                    value.push_str(";masked");
                }
                value
            }
            other => other.grade().to_string(),
        }
    }

    /// What would make this grade architectural, in words an operator can act
    /// on — or `None` when there is nothing to change.
    ///
    /// Concrete on purpose: the partition evolution to run, and the fact that
    /// files already written keep the grade cooperative until they are
    /// rewritten. A remedy that only said "partition on the boundary" would let
    /// an operator repartition, see nothing change, and stop trusting the grade.
    #[must_use]
    pub fn remedy(&self, table: &str) -> Option<String> {
        let Self::Cooperative { columns, masked } = self else {
            return None;
        };

        let mut steps = Vec::new();
        if !columns.is_empty() {
            let fields = columns
                .iter()
                .map(|column| format!("ADD PARTITION FIELD {column}"))
                .collect::<Vec<_>>()
                .join(", ");
            steps.push(format!(
                "ALTER TABLE {table} {fields} — then rewrite the files written before it. The \
                 grade turns architectural when every live file was written under a spec that \
                 partitions on {}, with the type it has today.",
                columns.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        if *masked {
            steps.push(
                "A column mask is always cooperative: every delivered file holds the raw \
                 column, and only the engine masks it. To withhold a column from every \
                 engine, deny the table and grant a view that omits it."
                    .to_string(),
            );
        }
        Some(steps.join(" "))
    }
}

/// An RFC 9651 sf-string, or a Display String when the text is not printable
/// ASCII.
fn structured_string(text: &str) -> String {
    if text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        let mut out = String::from("%\"");
        for byte in text.bytes() {
            if byte == b'%' || byte == b'"' || !(0x20..=0x7e).contains(&byte) {
                out.push_str(&format!("%{byte:02x}"));
            } else {
                out.push(byte as char);
            }
        }
        out.push('"');
        out
    }
}

/// Grades a caller's obligations on one table, over files read with `written`,
/// the schema of the served snapshot.
///
/// `live_specs` is the set of partition spec ids that snapshot's live manifests
/// were written under — `None` for a table with no snapshot, which has no files
/// and is graded by its default spec.
///
/// # Why the served snapshot, and not every spec the table has had
///
/// A filter is enforced by withholding files only if every file the caller may
/// be handed separates rows by the filter column. That is a property of the
/// files, so it is read from the specs files were *written* under. The table's
/// default spec alone overclaims — files written before an evolution are still
/// live and are not partitioned on the column. Every spec in `partition-specs`
/// underclaims forever — that list never forgets a spec, so an operator who
/// repartitioned and rewrote every file would still be told `cooperative`, and
/// the remedy would be a lie.
///
/// A filter that cannot be bound to this table grants no row, so it hands out no
/// file and weakens nothing.
#[must_use]
pub fn enforcement(
    metadata: &TableMetadata,
    written: &Schema,
    obligations: &crate::auth::Obligations,
    live_specs: Option<&BTreeSet<i32>>,
) -> Enforcement {
    if obligations.is_empty() {
        return Enforcement::None;
    }

    let history = ColumnHistory::from(metadata);
    let scan = ScanSchema::new(written, metadata);
    let aligned = aligned_columns(metadata, written, live_specs);

    let columns: BTreeSet<String> = obligations
        .row_filters
        .iter()
        .filter_map(|json| Filter::policy(json, &history).ok())
        .flat_map(|filter| {
            let unpruned = filter.unpruned_ids(&scan);
            filter
                .field_ids()
                .into_iter()
                .filter(|id| !aligned.contains(id) || unpruned.contains(id))
                .collect::<Vec<_>>()
        })
        .map(|id| history.name(id))
        .collect();
    let masked = !obligations.column_masks.is_empty();

    if columns.is_empty() && !masked {
        Enforcement::Architectural
    } else {
        Enforcement::Cooperative { columns, masked }
    }
}

/// Columns every live spec partitions by identity, by field id.
///
/// **Identity transforms only.** Every other transform is lossy — `days(ts)`
/// puts a whole day in one file, `bucket(16, id)` a sixteenth of all ids — so a
/// filter on the source column selects files whose other rows are forbidden.
///
/// Conservative rather than exact: `ts >= '2024-01-01' AND ts < '2024-01-02'`
/// against `days(ts)` *is* enforceable and is reported as unaligned anyway,
/// because deciding that needs a predicate model over transforms `iceberg-rust`
/// does not carry. The error runs in the safe direction, and so does a spec id
/// the metadata does not know: it aligns nothing.
fn aligned_columns(
    metadata: &TableMetadata,
    written: &Schema,
    live_specs: Option<&BTreeSet<i32>>,
) -> BTreeSet<i32> {
    let default = BTreeSet::from([metadata.default_partition_spec_id()]);
    live_specs
        .filter(|ids| !ids.is_empty())
        .unwrap_or(&default)
        .iter()
        .map(|id| identity_columns(metadata, written, *id))
        .reduce(|all, next| all.intersection(&next).copied().collect())
        .unwrap_or_default()
}

/// Source columns one spec partitions by identity.
///
/// None at all when `written` has lost the source of *any* field of the spec: a
/// scan then prunes by none of that spec's partition values, so its files are
/// handed out whatever the other fields say.
fn identity_columns(metadata: &TableMetadata, written: &Schema, spec_id: i32) -> BTreeSet<i32> {
    metadata
        .partition_spec_by_id(spec_id)
        .map(|spec| spec.fields())
        .filter(|fields| {
            fields
                .iter()
                .all(|field| written.field_by_id(field.source_id).is_some())
        })
        .unwrap_or_default()
        .iter()
        .filter(|field| field.transform == Transform::Identity)
        .map(|field| field.source_id)
        .collect()
}

// ============================================================================
// Reporting
// ============================================================================

use std::sync::OnceLock;
use std::time::Duration;

/// Tables already reported, so a hot table cannot flood the log.
///
/// Keyed by policy-set version *and* table, so editing the policies reports
/// again — the operator has changed the thing the warning is about, and
/// suppressing it then would hide the result of their edit.
///
/// Bounded and expiring: this is a diagnostic, and a diagnostic must not become
/// a memory leak on a catalog with a large number of restricted tables.
fn reported() -> &'static moka::sync::Cache<String, ()> {
    static REPORTED: OnceLock<moka::sync::Cache<String, ()>> = OnceLock::new();
    REPORTED.get_or_init(|| {
        moka::sync::Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(3600))
            .build()
    })
}

/// Warns, once per table per policy set, when a row filter cannot be enforced
/// by withholding files.
///
/// Derived from the grade rather than from a second reading of the rule, so the
/// log line and the header a caller sees cannot disagree. Says nothing for a
/// grade that is cooperative only because of a mask: that is stated on every
/// response and is not a partitioning mistake an operator can fix.
pub fn warn_if_cooperative(grade: &Enforcement, table: &str, policy_set_version: Option<&str>) {
    let Enforcement::Cooperative { columns, .. } = grade else {
        return;
    };
    if columns.is_empty() {
        return;
    }

    // A local cache key, not a namespace path — the same byte for the same
    // reason (neither field can contain one), and deliberately not
    // `names::PART_SEPARATOR`, which answers a different question.
    let key = format!("{}\u{1F}{table}", policy_set_version.unwrap_or("-"));
    if reported().get(&key).is_some() {
        return;
    }
    reported().insert(key, ());

    let columns: Vec<&str> = columns.iter().map(String::as_str).collect();
    tracing::warn!(
        table = %table,
        columns = ?columns,
        policy_set_version = policy_set_version.unwrap_or("-"),
        "Row filter references columns that are not identity partitions of every spec this \
         table's live files were written under, so it cannot be enforced by withholding \
         files. A scan plan applies the filter and returns it as the residual, so a \
         cooperating engine honours it, but an engine using its own storage credentials \
         reads the table unfiltered. Partition on the security boundary and rewrite the \
         older files to make this enforcement architectural."
    );
}

#[cfg(test)]
mod alignment_tests {
    use super::*;
    use iceberg::spec::{
        NestedField, PrimitiveType, Schema, SortOrder, TableMetadataBuilder, Transform, Type,
        UnboundPartitionSpec,
    };
    use serde_json::json;

    /// Table metadata partitioned on `region` with an identity transform, and
    /// `email` left unpartitioned.
    fn metadata(partition_on: Option<&str>) -> TableMetadata {
        metadata_with(partition_on, Transform::Identity)
    }

    /// The same, with the partition transform named explicitly.
    fn metadata_with(partition_on: Option<&str>, transform: Transform) -> TableMetadata {
        let schema = Schema::builder()
            .with_fields(vec![
                NestedField::required(1, "region", Type::Primitive(PrimitiveType::String)).into(),
                NestedField::optional(2, "email", Type::Primitive(PrimitiveType::String)).into(),
                NestedField::optional(3, "ts", Type::Primitive(PrimitiveType::Timestamp)).into(),
            ])
            .build()
            .expect("schema builds");

        let spec = match partition_on {
            Some(name) => {
                let source_id = schema
                    .as_struct()
                    .fields()
                    .iter()
                    .find(|f| f.name == name)
                    .expect("partition column is in the schema")
                    .id;
                UnboundPartitionSpec::builder()
                    .add_partition_field(source_id, format!("{name}_p"), transform)
                    .expect("partition field is valid")
                    .build()
            }
            None => UnboundPartitionSpec::builder().build(),
        };

        TableMetadataBuilder::new(
            schema,
            spec,
            SortOrder::unsorted_order(),
            "memory://wh/db/t".to_string(),
            iceberg::spec::FormatVersion::V2,
            std::collections::HashMap::new(),
        )
        .expect("metadata builds")
        .build()
        .expect("metadata builds")
        .metadata
    }

    /// A lossy transform puts permitted and forbidden rows in the same file, so
    /// withholding files does not withhold rows and the enforcement is
    /// cooperative — which is exactly what the warning has to say.
    #[test]
    fn a_transformed_partition_is_not_an_enforcement_boundary() {
        for (column, transform) in [
            ("region", Transform::Bucket(16)),
            ("region", Transform::Truncate(4)),
            ("region", Transform::Void),
            ("ts", Transform::Day),
            ("ts", Transform::Hour),
            ("ts", Transform::Month),
            ("ts", Transform::Year),
        ] {
            let metadata = metadata_with(Some(column), transform);
            assert!(
                default_identity_columns(&metadata).is_empty(),
                "{transform:?} does not separate rows by column value"
            );

            let value = match column {
                "ts" => "2026-01-01T00:00:00",
                _ => "EU",
            };
            let filter = json!({ "type": "eq", "term": column, "value": value });
            assert_eq!(
                unaligned_columns_for_test(&filter, &metadata)
                    .into_iter()
                    .collect::<Vec<_>>(),
                vec![column.to_string()],
                "{transform:?} must be reported as cooperative"
            );
        }
    }

    /// Table metadata partitioned on a *nested* column by identity.
    fn metadata_nested() -> TableMetadata {
        let schema = Schema::builder()
            .with_fields(vec![
                NestedField::required(
                    1,
                    "user",
                    Type::Struct(iceberg::spec::StructType::new(vec![
                        NestedField::required(2, "region", Type::Primitive(PrimitiveType::String))
                            .into(),
                    ])),
                )
                .into(),
                NestedField::optional(3, "region", Type::Primitive(PrimitiveType::String)).into(),
            ])
            .build()
            .expect("schema builds");

        let spec = UnboundPartitionSpec::builder()
            .add_partition_field(2, "user_region".to_string(), Transform::Identity)
            .expect("partition field is valid")
            .build();

        TableMetadataBuilder::new(
            schema,
            spec,
            SortOrder::unsorted_order(),
            "memory://wh/db/t".to_string(),
            iceberg::spec::FormatVersion::V2,
            std::collections::HashMap::new(),
        )
        .expect("metadata builds")
        .build()
        .expect("metadata builds")
        .metadata
    }

    /// A nested partition column must be compared by its **full** name. The leaf
    /// name is what `NestedField::name` carries, and using it matches a filter on
    /// an unrelated top-level column of the same name while missing the filter
    /// that actually named the nested one.
    #[test]
    fn a_nested_partition_column_is_compared_by_its_full_name() {
        let metadata = metadata_nested();

        assert_eq!(
            default_identity_columns(&metadata)
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["user.region".to_string()],
        );

        let on_nested = json!({ "type": "eq", "term": "user.region", "value": "EU" });
        assert!(
            unaligned_columns_for_test(&on_nested, &metadata).is_empty(),
            "the partitioned column is aligned"
        );

        let on_top_level = json!({ "type": "eq", "term": "region", "value": "EU" });
        assert_eq!(
            unaligned_columns_for_test(&on_top_level, &metadata)
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["region".to_string()],
            "a different column that shares the leaf name is not aligned"
        );
    }

    /// The source column is what matters, not the partition field's name: a
    /// spec may name the field `region_p` while the filter says `region`.
    #[test]
    fn partition_columns_are_source_names() {
        let columns = default_identity_columns(&metadata(Some("region")));
        assert!(
            columns.contains("region"),
            "expected the source column name, got {columns:?}"
        );
    }

    /// A filter over a partition column *is* enforceable by withholding files,
    /// so nothing is reported.
    #[test]
    fn a_partition_aligned_filter_reports_nothing() {
        let filter = serde_json::json!({ "type": "eq", "term": "region", "value": "EU" });
        assert!(unaligned_columns_for_test(&filter, &metadata(Some("region"))).is_empty());
    }

    /// The case worth warning about: permitted and forbidden rows share files,
    /// so no file-level decision separates them.
    #[test]
    fn a_filter_on_a_non_partition_column_is_reported() {
        let filter = serde_json::json!({ "type": "eq", "term": "email", "value": "a@b.c" });
        let unaligned = unaligned_columns_for_test(&filter, &metadata(Some("region")));
        assert_eq!(
            unaligned.into_iter().collect::<Vec<_>>(),
            vec!["email".to_string()]
        );
    }

    /// A policy's names are read the way the plan reads them, which is without
    /// regard to case where that leaves one column.
    #[test]
    fn a_column_is_graded_as_the_one_the_plan_reads() {
        for spelled in ["region", "Region"] {
            let filter = json!({ "type": "eq", "term": spelled, "value": "EU" });
            assert_eq!(
                grade(&metadata(Some("region")), &only_filter(&filter), None),
                Enforcement::Architectural,
                "{spelled}"
            );
        }
        let by_id = json!({
            "type": "eq",
            "left": { "type": "reference", "id": 2 },
            "right": { "type": "literal", "value": "a@b.c" }
        });
        assert!(unaligned_columns_for_test(&by_id, &metadata(Some("region"))).contains("email"));
    }

    /// A mixed filter is only as strong as its weakest column.
    #[test]
    fn a_mixed_filter_reports_only_the_unaligned_column() {
        let filter = serde_json::json!({
            "type": "and",
            "left":  { "type": "eq", "term": "region", "value": "EU" },
            "right": { "type": "eq", "term": "email", "value": "a@b.c" }
        });
        let unaligned = unaligned_columns_for_test(&filter, &metadata(Some("region")));
        assert_eq!(
            unaligned.into_iter().collect::<Vec<_>>(),
            vec!["email".to_string()],
            "the partition column is fine; only the other one degrades enforcement"
        );
    }

    /// An unpartitioned table can enforce no filter architecturally at all.
    #[test]
    fn an_unpartitioned_table_aligns_with_nothing() {
        let filter = serde_json::json!({ "type": "eq", "term": "region", "value": "EU" });
        let unaligned = unaligned_columns_for_test(&filter, &metadata(None));
        assert_eq!(
            unaligned.into_iter().collect::<Vec<_>>(),
            vec!["region".to_string()]
        );
    }

    /// No filters means nothing to report, and no work done.
    #[test]
    fn no_filters_reports_nothing() {
        warn_if_cooperative(&Enforcement::None, "db.t", Some("v1"));
    }

    fn default_identity_columns(metadata: &TableMetadata) -> BTreeSet<String> {
        let schema = metadata.current_schema();
        identity_columns(metadata, schema, metadata.default_partition_spec_id())
            .into_iter()
            .map(|id| schema.name_by_field_id(id).expect("a column").to_string())
            .collect()
    }

    fn grade(
        metadata: &TableMetadata,
        obligations: &crate::auth::Obligations,
        live: Option<&BTreeSet<i32>>,
    ) -> Enforcement {
        enforcement(metadata, metadata.current_schema(), obligations, live)
    }

    fn only_filter(filter: &serde_json::Value) -> crate::auth::Obligations {
        crate::auth::Obligations {
            row_filters: vec![filter.clone()],
            column_masks: Default::default(),
        }
    }

    /// The unaligned columns of one filter against the default spec — the
    /// grade, read for its columns.
    fn unaligned_columns_for_test(
        filter: &serde_json::Value,
        metadata: &TableMetadata,
    ) -> BTreeSet<String> {
        match grade(metadata, &only_filter(filter), None) {
            Enforcement::Cooperative { columns, .. } => columns,
            _ => BTreeSet::new(),
        }
    }

    /// `metadata(None)` evolved once: spec 0 unpartitioned, spec 1 (the new
    /// default) partitioned by identity on `region`.
    fn evolved_to_region() -> TableMetadata {
        let base = metadata(None);
        let spec = UnboundPartitionSpec::builder()
            .add_partition_field(1, "region_p".to_string(), Transform::Identity)
            .expect("partition field is valid")
            .build();
        TableMetadataBuilder::new_from_metadata(base, None)
            .add_default_partition_spec(spec)
            .expect("spec is valid")
            .build()
            .expect("metadata builds")
            .metadata
    }

    /// Files written before the evolution are still live and hold every
    /// region. Reading the default spec alone called this architectural — the
    /// dangerous direction.
    #[test]
    fn a_column_partitioned_only_by_the_newest_spec_is_cooperative() {
        let metadata = evolved_to_region();
        let live: BTreeSet<i32> = [0, 1].into();
        let filter = json!({ "type": "eq", "term": "region", "value": "EU" });

        assert_eq!(
            grade(&metadata, &only_filter(&filter), Some(&live)),
            Enforcement::Cooperative {
                columns: ["region".to_string()].into(),
                masked: false
            },
        );
    }

    /// Once every live file was written under the new spec, the old one is
    /// history: it stays in `partition-specs` forever, and counting it would
    /// make the remedy impossible to follow.
    #[test]
    fn rewritten_under_the_new_spec_turns_architectural() {
        let metadata = evolved_to_region();
        let live: BTreeSet<i32> = [1].into();
        let filter = json!({ "type": "eq", "term": "region", "value": "EU" });

        assert_eq!(
            grade(&metadata, &only_filter(&filter), Some(&live)),
            Enforcement::Architectural,
        );
    }

    /// A spec id the metadata does not carry aligns nothing.
    #[test]
    fn an_unknown_live_spec_aligns_nothing() {
        let metadata = metadata(Some("region"));
        let live: BTreeSet<i32> = [0, 42].into();
        let filter = json!({ "type": "eq", "term": "region", "value": "EU" });

        assert!(matches!(
            grade(&metadata, &only_filter(&filter), Some(&live)),
            Enforcement::Cooperative { .. }
        ));
    }

    /// The file holds the raw column whatever the filter does.
    #[test]
    fn a_mask_is_never_architectural() {
        let metadata = metadata(Some("region"));
        let obligations = crate::auth::Obligations {
            row_filters: vec![json!({ "type": "eq", "term": "region", "value": "EU" })],
            column_masks: vec![crate::auth::Mask::columns(["email".to_string()])],
        };

        assert_eq!(
            grade(&metadata, &obligations, None),
            Enforcement::Cooperative {
                columns: BTreeSet::new(),
                masked: true
            },
        );
    }

    /// What selects all files or none is enforced by selecting. That includes a
    /// filter this table cannot carry, which grants no row.
    #[test]
    fn a_filter_that_selects_no_file_is_architectural() {
        let metadata = metadata(Some("region"));
        for filter in [
            json!(false),
            json!({ "type": "eq", "term": "no_such_column", "value": 1 }),
        ] {
            assert_eq!(
                grade(&metadata, &only_filter(&filter), None),
                Enforcement::Architectural,
                "{filter}"
            );
        }
    }

    /// Specs and schemas as a document, for the tables a builder will not make.
    fn evolved(specs: serde_json::Value, schemas: serde_json::Value) -> TableMetadata {
        serde_json::from_value(json!({
            "format-version": 2,
            "table-uuid": uuid::Uuid::new_v4(),
            "location": "memory://wh/db/t",
            "last-sequence-number": 1,
            "last-updated-ms": 1_700_000_000_000_i64,
            "last-column-id": 10,
            "current-schema-id": schemas.as_array().map_or(0, |all| all.len() - 1),
            "schemas": schemas,
            "partition-specs": specs,
            "default-spec-id": specs.as_array().map_or(0, |all| all.len() - 1),
            "last-partition-id": 1001,
            "sort-orders": [{ "order-id": 0, "fields": [] }],
            "default-sort-order-id": 0,
        }))
        .expect("metadata")
    }

    /// A scan prunes by none of a spec's partition values once one of its source
    /// columns is gone, so files of the forbidden region are handed out too.
    #[test]
    fn a_spec_that_lost_a_source_column_aligns_nothing() {
        let field = |id: i32, name: &str| json!({ "id": id, "name": name, "required": false, "type": "string" });
        let metadata = evolved(
            json!([{ "spec-id": 0, "fields": [
                { "source-id": 1, "field-id": 1000, "name": "region", "transform": "identity" },
                { "source-id": 2, "field-id": 1001, "name": "x", "transform": "identity" }
            ]}, { "spec-id": 1, "fields": [
                { "source-id": 1, "field-id": 1000, "name": "region", "transform": "identity" }
            ]}]),
            json!([
                { "type": "struct", "schema-id": 0, "fields": [field(1, "region"), field(2, "x")] },
                { "type": "struct", "schema-id": 1, "fields": [field(1, "region")] }
            ]),
        );
        let live = BTreeSet::from([0, 1]);
        let filter = only_filter(&json!({ "type": "not-eq", "term": "region", "value": "US" }));
        assert!(matches!(
            enforcement(&metadata, metadata.current_schema(), &filter, Some(&live)),
            Enforcement::Cooperative { .. }
        ));
        let before = metadata.schema_by_id(0).expect("schema");
        assert_eq!(
            enforcement(&metadata, before, &filter, Some(&live)),
            Enforcement::Architectural,
            "a snapshot from before the drop still prunes by it"
        );
    }

    /// Files from before a promotion hold the partition value in the old type,
    /// which never equals one in the new: `tenant != 7` selected tenant 7's.
    #[test]
    fn a_promoted_partition_column_aligns_nothing() {
        let schema = |id: i32, ty: &str| {
            json!({ "type": "struct", "schema-id": id, "fields": [
                { "id": 1, "name": "tenant", "required": false, "type": ty }
            ]})
        };
        let metadata = evolved(
            json!([{ "spec-id": 0, "fields": [
                { "source-id": 1, "field-id": 1000, "name": "tenant", "transform": "identity" }
            ]}]),
            json!([schema(0, "int"), schema(1, "long")]),
        );
        let filter = json!({ "type": "not-eq", "term": "tenant", "value": 7 });
        assert_eq!(
            unaligned_columns_for_test(&filter, &metadata),
            BTreeSet::from(["tenant".to_string()])
        );
    }

    #[test]
    fn no_obligations_is_none() {
        assert_eq!(
            grade(&metadata(None), &crate::auth::Obligations::default(), None),
            Enforcement::None
        );
    }

    /// The header is an RFC 9651 Item: a token, then parameters.
    #[test]
    fn the_header_is_a_structured_field() {
        assert_eq!(Enforcement::None.header_value(), "none");
        assert_eq!(Enforcement::Architectural.header_value(), "architectural");
        assert_eq!(
            Enforcement::Cooperative {
                columns: ["region".to_string(), "ts".to_string()].into(),
                masked: true
            }
            .header_value(),
            r#"cooperative;columns="region,ts";masked"#
        );
        assert_eq!(
            Enforcement::Cooperative {
                columns: BTreeSet::new(),
                masked: true
            }
            .header_value(),
            "cooperative;masked"
        );
    }

    /// A column name that is not printable ASCII becomes a Display String, so
    /// the value is still a valid header.
    #[test]
    fn a_non_ascii_column_is_a_display_string() {
        let value = Enforcement::Cooperative {
            columns: ["région".to_string(), r#"a"b"#.to_string()].into(),
            masked: false,
        }
        .header_value();
        assert_eq!(value, r#"cooperative;columns=%"a%22b,r%c3%a9gion""#);
        assert!(axum::http::HeaderValue::from_str(&value).is_ok());
    }

    /// The remedy names the statement to run and what else it takes.
    #[test]
    fn the_remedy_is_concrete() {
        let remedy = Enforcement::Cooperative {
            columns: ["region".to_string()].into(),
            masked: true,
        }
        .remedy("sales.orders")
        .expect("a remedy");
        assert!(remedy.contains("ALTER TABLE sales.orders ADD PARTITION FIELD region"));
        assert!(remedy.contains("rewrite the files written before it"));
        assert!(remedy.contains("A column mask is always cooperative"));
        assert_eq!(Enforcement::Architectural.remedy("t"), None);
    }
}

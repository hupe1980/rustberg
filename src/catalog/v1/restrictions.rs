//! `read-restrictions`: the row filter and column projections a conforming
//! reader must apply.
//!
//! Withholding storage access enforces a restriction against anything reading
//! *through* this catalog. It does nothing about an engine holding its own
//! storage credentials, which reads the Parquet directly — and that engine is the
//! one this reaches. The two are stacked rather than alternatives, under one
//! rule: **reporting a restriction never relaxes withholding it.** A table
//! carrying obligations still gets no credential and no signer block.
//!
//! It is cooperative. A conforming reader must apply the restriction and must
//! fail the query rather than return raw rows; a hostile one ignores it.
//!
//! # A restriction this table cannot carry
//!
//! The spec's vocabulary is bounded — nine projection actions, comparisons and
//! set membership over field ids — and a broad permit's filter may name a column
//! this table does not have. Such a filter is published as **`false`**: the
//! caller reads the metadata and none of the rows.
//!
//! Omitting it would tell a conforming reader the table is unrestricted, which is
//! worse than saying nothing because the reader has done everything right.
//! Refusing the load would break every table the policy does not fit.

use std::collections::{BTreeSet, HashMap, HashSet};

use iceberg::expr::Predicate;
use iceberg::spec::{NestedFieldRef, Schema, TableMetadata, Type};
use serde::Serialize;
use serde_json::{Value, json};

use crate::auth::Obligations;
use crate::error::{AppError, Result};
use crate::predicate::{ColumnHistory, Filter};

/// The restrictions a reader must apply, as `LoadTableResult.read-restrictions`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct ReadRestrictions {
    /// One action per column, addressed by field id.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required_column_projections: Vec<ColumnProjection>,
    /// Rows the reader may return. Absent means no mandatory filtering.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_row_filter: Option<Value>,
}

/// One column-projection action.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct ColumnProjection {
    /// The spec's action name.
    pub action: &'static str,
    /// Field id of the column being projected.
    pub field_id: i32,
}

/// `replace-with-null` is illegal on a required field — the spec says a server
/// must not return it and a reader that receives one must fail the query. The
/// fallback covers every type, including structs, which it fills recursively.
const NULLABLE_ACTION: &str = "replace-with-null";
const REQUIRED_ACTION: &str = "mask-to-fixed-value";

/// The restrictions to publish for this caller on this table, or `None` when
/// policy attaches none.
///
/// The handler's entry point: one call, so `loadTable`, `createTable` and
/// `registerTable` cannot drift in what they publish.
///
/// # Errors
///
/// [`AppError::Forbidden`] when a mask cannot be expressed in the spec's
/// vocabulary. A row filter that cannot is published as `false` instead.
pub fn for_table(
    metadata: &TableMetadata,
    obligations: &Obligations,
) -> Result<Option<ReadRestrictions>> {
    if obligations.is_empty() {
        return Ok(None);
    }
    let columns = ColumnHistory::from(metadata);
    let masked = super::plan::masked_field_ids(&columns, obligations);
    let projections = column_projections(&columns, &masked)?;
    let filter = RowFilter::bind(&columns, obligations).map(|filter| filter.to_json());

    if projections.is_empty() && filter.is_none() {
        return Ok(None);
    }

    Ok(Some(ReadRestrictions {
        required_column_projections: projections,
        required_row_filter: filter,
    }))
}

/// One action per masked column, with the spec's three structural rules applied.
///
/// 1. **At most one projection per field id** — the set makes this free.
/// 2. **Never both a nested field and something inside it.** `masked` holds a
///    masked struct *and* everything under it, because that is what the internal
///    checks need. On the wire only the outermost survives: a projection on the
///    struct already covers its fields, and sending both is a response the spec
///    says a reader must fail.
/// 3. **Never a map's key field.** Masking a key can collapse distinct keys into
///    one or null them, which readers silently coalesce — data loss rather than
///    redaction. A policy that asks for it is refused rather than trimmed,
///    because trimming would leave the key readable while the policy says
///    otherwise. A key under a masked map is covered by the map.
///
/// Read across every schema the table has had: a masked field the current one
/// dropped is still in the files an older snapshot reads.
fn column_projections(
    columns: &ColumnHistory<'_>,
    masked: &HashSet<i32>,
) -> Result<Vec<ColumnProjection>> {
    if masked.is_empty() {
        return Ok(Vec::new());
    }

    // Rule 2: keep only the outermost masked field of each chain. A field whose
    // ancestor is masked is already covered by that ancestor's projection.
    //
    // The chain comes from the schema's own nesting, not from splitting the
    // dotted name Iceberg renders a nested field with. Nothing forbids a
    // top-level column literally called `user.address`, and inferring ancestry
    // from the name treats it as a child of `user` — so masking both `user` and
    // `user.address` published only `user`, and the column the policy explicitly
    // named came back unmasked.
    let parents: HashMap<i32, i32> = columns
        .schemas()
        .flat_map(super::plan::parent_ids)
        .collect();
    let outermost: BTreeSet<i32> = masked
        .iter()
        .copied()
        .filter(|id| !has_masked_ancestor(&parents, *id, masked))
        .collect();

    let keys: HashSet<i32> = columns.schemas().flat_map(map_key_field_ids).collect();
    if let Some(id) = outermost.iter().find(|id| keys.contains(id)) {
        return Err(AppError::Forbidden(format!(
            "Policy withholds '{}', which is the key of a map. A projection on a map \
             key can collapse or null distinct keys, so the specification forbids one and \
             a reader must reject it. Mask the map or its value instead.",
            columns.name(*id)
        )));
    }

    outermost
        .into_iter()
        .map(|field_id| {
            let field = columns.field(field_id).ok_or_else(|| {
                AppError::Forbidden(format!(
                    "Policy withholds field id {field_id}, which this table never had."
                ))
            })?;
            Ok(ColumnProjection {
                action: if field.required {
                    REQUIRED_ACTION
                } else {
                    NULLABLE_ACTION
                },
                field_id,
            })
        })
        .collect()
}

/// Whether any field enclosing `id` is itself masked.
///
/// Walks up the schema's nesting until it reaches a top-level field, which has
/// no parent and therefore terminates the loop.
fn has_masked_ancestor(parents: &HashMap<i32, i32>, id: i32, masked: &HashSet<i32>) -> bool {
    let mut current = id;
    while let Some(&parent) = parents.get(&current) {
        if masked.contains(&parent) {
            return true;
        }
        current = parent;
    }
    false
}

/// Every field id that is the key half of a map.
fn map_key_field_ids(schema: &Schema) -> HashSet<i32> {
    fn walk(field: &NestedFieldRef, out: &mut HashSet<i32>) {
        match &*field.field_type {
            Type::Struct(structure) => {
                for nested in structure.fields() {
                    walk(nested, out);
                }
            }
            Type::List(list) => walk(&list.element_field, out),
            Type::Map(map) => {
                out.insert(map.key_field.id);
                walk(&map.key_field, out);
                walk(&map.value_field, out);
            }
            Type::Primitive(_) | Type::Variant(_) => {}
        }
    }

    let mut out = HashSet::new();
    for field in schema.as_struct().fields() {
        walk(field, &mut out);
    }
    out
}

/// The policy's row filters, bound to one table.
///
/// Bound once: the filter `loadTable` publishes and the one a plan prunes by
/// are two forms of this value, so they cannot disagree about a name or a
/// literal. The matching permits' filters are OR-ed, for the reason
/// [`Obligations::row_filters`] gives: permits grant, so a caller sees the union.
///
/// # A filter this table cannot carry denies every row
///
/// A broad permit's filter may name a column this table does not have:
/// `resource in Tenant::"acme"` with `@row_filter("region = 'EU'")` reaches
/// every table in the tenant, and most have no `region`. **Omitting** it tells a
/// conforming reader this table is unrestricted. **Refusing the load** makes an
/// ordinary policy shape break every table it does not fit. So its branch is
/// `false`: the metadata is readable and, on that permit's account, no rows are.
/// Whole-branch rather than per-term, because `false` under a `not` would grant.
pub(super) struct RowFilter {
    /// One per matching permit; `None` grants no row.
    branches: Vec<Option<(Filter, Value)>>,
}

impl RowFilter {
    /// Binds the filters, or `None` when policy restricts no rows.
    pub(super) fn bind(columns: &ColumnHistory<'_>, obligations: &Obligations) -> Option<Self> {
        let bind = |json| {
            let filter = Filter::policy(json, columns)?;
            let published = filter.to_json()?;
            iceberg::Result::Ok((filter, published))
        };
        let branches: Vec<_> = obligations
            .row_filters
            .iter()
            .map(|json| {
                bind(json)
                    .inspect_err(|reason| {
                        tracing::warn!(
                            %reason,
                            "A policy row filter cannot be bound to this table; it grants no rows"
                        );
                    })
                    .ok()
            })
            .collect();
        (!branches.is_empty()).then_some(Self { branches })
    }

    /// The spec's form, with every column an `IdReference` so the filter stays
    /// valid across a rename.
    pub(super) fn to_json(&self) -> Value {
        self.branches
            .iter()
            .map(|branch| match branch {
                Some((_, published)) => published.clone(),
                None => Value::Bool(false),
            })
            .reduce(|left, right| json!({ "type": "or", "left": left, "right": right }))
            .unwrap_or(Value::Bool(false))
    }

    /// What a plan over files written with `schema` prunes by. A branch over a
    /// column that schema does not have grants no file.
    pub(super) fn predicate(&self, schema: &Schema) -> Predicate {
        self.branches
            .iter()
            .map(|branch| {
                branch
                    .as_ref()
                    .and_then(|(filter, _)| filter.exact_predicate(schema))
                    .unwrap_or(Predicate::AlwaysFalse)
            })
            .reduce(Predicate::or)
            .unwrap_or(Predicate::AlwaysFalse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{ListType, MapType, NestedField, PrimitiveType, StructType};
    use std::sync::Arc;

    fn row_filter(schema: &Schema, obligations: &Obligations) -> Option<Value> {
        RowFilter::bind(&ColumnHistory::from(schema), obligations).map(|filter| filter.to_json())
    }

    fn metadata() -> TableMetadata {
        iceberg::spec::TableMetadataBuilder::new(
            schema(),
            iceberg::spec::UnboundPartitionSpec::builder().build(),
            iceberg::spec::SortOrder::unsorted_order(),
            "memory://wh/db/t".to_string(),
            iceberg::spec::FormatVersion::V2,
            HashMap::new(),
        )
        .and_then(|builder| builder.build())
        .expect("metadata builds")
        .metadata
    }

    fn schema() -> Schema {
        Schema::builder()
            .with_fields(vec![
                NestedField::optional(1, "region", Type::Primitive(PrimitiveType::String)).into(),
                NestedField::required(2, "id", Type::Primitive(PrimitiveType::Long)).into(),
                NestedField::optional(
                    3,
                    "user",
                    Type::Struct(StructType::new(vec![
                        NestedField::optional(4, "ssn", Type::Primitive(PrimitiveType::String))
                            .into(),
                    ])),
                )
                .into(),
                NestedField::optional(
                    5,
                    "tags",
                    Type::Map(MapType::new(
                        Arc::new(NestedField::required(
                            6,
                            "key",
                            Type::Primitive(PrimitiveType::String),
                        )),
                        Arc::new(NestedField::optional(
                            7,
                            "value",
                            Type::Primitive(PrimitiveType::String),
                        )),
                    )),
                )
                .into(),
                NestedField::optional(
                    8,
                    "scores",
                    Type::List(ListType {
                        element_field: Arc::new(NestedField::optional(
                            9,
                            "element",
                            Type::Primitive(PrimitiveType::Long),
                        )),
                    }),
                )
                .into(),
            ])
            .build()
            .expect("schema builds")
    }

    fn obs(filters: Vec<Value>, masks: &[&str]) -> Obligations {
        Obligations {
            row_filters: filters,
            column_masks: if masks.is_empty() {
                Vec::new()
            } else {
                vec![crate::auth::Mask::columns(masks.iter().copied())]
            },
        }
    }

    /// An optional column gets `replace-with-null`; a required one cannot, because
    /// the spec forbids it and says a reader must fail the query.
    #[test]
    fn a_required_column_is_masked_to_a_fixed_value() {
        let schema = schema();
        let masked = HashSet::from([1, 2]);
        let projections =
            column_projections(&ColumnHistory::from(&schema), &masked).expect("both express");

        let by_id: HashMap<i32, &str> =
            projections.iter().map(|p| (p.field_id, p.action)).collect();
        assert_eq!(by_id[&1], "replace-with-null", "region is optional");
        assert_eq!(by_id[&2], "mask-to-fixed-value", "id is required");
    }

    /// The spec forbids a projection on both a nested field and anything inside
    /// it. Internally a masked struct carries its descendants, so only the
    /// outermost may go on the wire.
    #[test]
    fn only_the_outermost_masked_field_is_published() {
        let schema = schema();
        // What `masked_field_ids` produces for `@column_mask("user")`.
        let masked = HashSet::from([3, 4]);
        let projections =
            column_projections(&ColumnHistory::from(&schema), &masked).expect("expressible");
        assert_eq!(projections.len(), 1, "got {projections:?}");
        assert_eq!(projections[0].field_id, 3, "the struct, not its field");
    }

    /// Masking a map key can collapse or null distinct keys, so the spec forbids
    /// it outright.
    #[test]
    fn a_mask_on_a_map_key_is_refused() {
        let schema = schema();
        let refused = column_projections(&ColumnHistory::from(&schema), &HashSet::from([6]));
        assert!(
            matches!(refused, Err(AppError::Forbidden(_))),
            "got {refused:?}"
        );
    }

    #[test]
    fn map_keys_are_found_through_nesting() {
        assert_eq!(map_key_field_ids(&schema()), HashSet::from([6]));
    }

    /// Names become field ids, which is what keeps the filter valid across a
    /// rename.
    #[test]
    fn a_row_filter_is_rewritten_to_field_ids() {
        let schema = schema();
        let obligations = obs(
            vec![json!({ "type": "eq", "term": "region", "value": "EU" })],
            &[],
        );
        let filter = row_filter(&schema, &obligations).expect("a filter is present");
        assert_eq!(
            filter,
            json!({
                "type": "eq",
                "left": { "type": "reference", "id": 1 },
                "right": { "type": "literal", "value": "EU" }
            })
        );
    }

    /// Permits grant, so several filters become a disjunction.
    #[test]
    fn several_row_filters_are_or_ed() {
        let schema = schema();
        let obligations = obs(
            vec![
                json!({ "type": "eq", "term": "region", "value": "EU" }),
                json!({ "type": "eq", "term": "region", "value": "US" }),
            ],
            &[],
        );
        let filter = row_filter(&schema, &obligations).expect("a filter is present");
        assert_eq!(filter["type"], "or");
        assert_eq!(filter["left"]["left"]["id"], 1);
        assert_eq!(filter["right"]["right"]["value"], "US");
    }

    /// A transform cannot be expressed. Dropping it would widen the filter — a
    /// weaker restriction handed over as though it were the policy — so it
    /// becomes `false` and the caller sees no rows.
    #[test]
    fn a_transform_term_becomes_false_rather_than_widening() {
        let schema = schema();
        let obligations = obs(
            vec![json!({
                "type": "eq",
                "term": { "type": "transform", "transform": "day", "term": "ts" },
                "value": 1
            })],
            &[],
        );
        assert_eq!(
            row_filter(&schema, &obligations),
            Some(Value::Bool(false)),
            "an inexpressible filter denies every row"
        );
    }

    /// A filter naming a column this table does not have is the broad-permit
    /// case: `resource in Tenant::"acme"` reaches tables with no `region`. It
    /// denies rather than refusing the load, and above all rather than being
    /// dropped — a dropped filter tells a conforming reader the table is
    /// unrestricted.
    #[test]
    fn an_unknown_column_denies_every_row() {
        let schema = schema();
        let obligations = obs(
            vec![json!({ "type": "eq", "term": "nope", "value": 1 })],
            &[],
        );
        assert_eq!(row_filter(&schema, &obligations), Some(Value::Bool(false)));
    }

    /// One expressible filter and one that is not: the disjunction keeps both,
    /// because permits grant and dropping the unusable branch would widen the
    /// result to whatever the others allow.
    #[test]
    fn an_inexpressible_branch_does_not_widen_the_others() {
        let schema = schema();
        let obligations = obs(
            vec![
                json!({ "type": "eq", "term": "region", "value": "EU" }),
                json!({ "type": "eq", "term": "nope", "value": 1 }),
            ],
            &[],
        );
        let filter = row_filter(&schema, &obligations).expect("present");
        assert_eq!(filter["type"], "or");
        assert_eq!(filter["right"], Value::Bool(false));
        assert_eq!(filter["left"]["left"]["id"], 1);
    }

    /// A filter already written with id references passes through, having been
    /// checked against this table.
    #[test]
    fn an_id_reference_passes_through_after_checking() {
        let schema = schema();
        let obligations = obs(
            vec![json!({
                "type": "eq",
                "left": { "type": "reference", "id": 1 },
                "right": { "type": "literal", "value": "EU" }
            })],
            &[],
        );
        let filter = row_filter(&schema, &obligations).expect("present");
        assert_eq!(filter["left"]["id"], 1);

        let bad = obs(
            vec![json!({
                "type": "eq",
                "left": { "type": "reference", "id": 999 },
                "right": { "type": "literal", "value": "EU" }
            })],
            &[],
        );
        assert_eq!(
            row_filter(&schema, &bad),
            Some(Value::Bool(false)),
            "an id this table does not have denies rather than widening"
        );
    }

    /// No obligations, nothing published — the common case, and the one that must
    /// not add a field to every response.
    #[test]
    fn an_unrestricted_table_publishes_nothing() {
        let none = for_table(&metadata(), &obs(Vec::new(), &[])).expect("no obligations");
        assert!(none.is_none());
    }

    /// Both halves together, as they appear on the wire.
    #[test]
    fn both_halves_serialise_in_the_spec_shape() {
        let metadata = metadata();
        let user = metadata.current_schema().field_id_by_name("user");
        let obligations = obs(
            vec![json!({ "type": "eq", "term": "region", "value": "EU" })],
            &["user"],
        );
        let restrictions = for_table(&metadata, &obligations)
            .expect("expressible")
            .expect("present");
        let wire = serde_json::to_value(&restrictions).expect("serialises");
        assert_eq!(
            wire,
            json!({
                "required-column-projections": [
                    { "action": "replace-with-null", "field-id": user }
                ],
                "required-row-filter": {
                    "type": "eq",
                    "left": { "type": "reference", "id": 1 },
                    "right": { "type": "literal", "value": "EU" }
                }
            })
        );
    }

    /// Masking a whole map is what the refusal above tells an author to do, so
    /// it must work: one projection on the map, none on its key.
    #[test]
    fn a_mask_on_a_whole_map_is_published() {
        let projections =
            column_projections(&ColumnHistory::from(&schema()), &HashSet::from([5, 6, 7]))
                .expect("expressible");
        assert_eq!(projections.len(), 1, "got {projections:?}");
        assert_eq!(projections[0].field_id, 5);
    }
}

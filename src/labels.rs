//! Table labels: classification a policy can select by, kept beside the table.
//!
//! The wire shape is the REST spec's `Labels`: flat key-value `object-labels` on
//! the table, and per-field `fields` addressed by **field-id**. Ids, not names,
//! because a classification has to survive a rename — a mask on "every field
//! labelled `pii`" that a rename could escape would fail open and quietly.
//!
//! Labels are this catalog's enrichment: never written into table metadata, never
//! forwarded to a federated mount, and served on `loadTable` with the ETag moving
//! when they change.
//!
//! Policy reads them in two places, split by what they label. Object labels are
//! Cedar entity **tags** on the table (`resource.hasTag("k")`), so a permit or a
//! forbid can select tables. Field labels are selected by the `@mask_label`
//! annotation, resolved per table to field-ids — which columns to withhold is an
//! obligation, not a decision.

use std::collections::{BTreeMap, BTreeSet};

use iceberg::spec::Schema;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};

/// Most labels one object or one field may carry.
pub const MAX_LABELS: usize = 64;
/// Longest key or value, in bytes.
pub const MAX_LABEL_LEN: usize = 256;

/// The spec's `Labels`: on the table as a whole, and per field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Labels {
    /// Labels on the table as a whole. Policy reads them as entity tags.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub object_labels: BTreeMap<String, String>,
    /// Labels per field, by field-id. Ordered by id; at most one entry per id.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldLabels>,
}

/// The spec's `FieldLabels`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FieldLabels {
    /// The field's id in the table schema.
    pub field_id: i32,
    /// Flat key-value labels on this field.
    pub labels: BTreeMap<String, String>,
}

impl Labels {
    /// True when there is nothing to serve.
    pub fn is_empty(&self) -> bool {
        self.object_labels.is_empty() && self.fields.is_empty()
    }

    /// Checks shape and bounds, and that every field-id exists in `schema`.
    ///
    /// Normalises as it goes: empty field entries are dropped and fields are
    /// ordered by id, so two writes meaning the same thing store the same bytes
    /// and serve the same ETag.
    ///
    /// # Errors
    ///
    /// [`AppError::BadRequest`] naming the first problem.
    pub fn validated(mut self, schema: &Schema) -> Result<Self> {
        check_map("object-labels", &self.object_labels)?;
        let mut seen = BTreeSet::new();
        for field in &self.fields {
            if !seen.insert(field.field_id) {
                return Err(AppError::BadRequest(format!(
                    "Field-id {} is labelled twice. Merge its labels into one entry.",
                    field.field_id
                )));
            }
            if schema.field_by_id(field.field_id).is_none() {
                return Err(AppError::BadRequest(format!(
                    "Labels name field-id {}, which the table schema does not have.",
                    field.field_id
                )));
            }
            check_map(&format!("field {}", field.field_id), &field.labels)?;
        }
        self.fields.retain(|field| !field.labels.is_empty());
        self.fields.sort_by_key(|field| field.field_id);
        Ok(self)
    }

    /// Re-keys field labels from `from`'s ids to `to`'s, by column path.
    ///
    /// A create request's schema carries the client's ids, and the catalog
    /// assigns fresh ones. Matching by full path is what keeps `user.ssn`'s label
    /// on `user.ssn` rather than on whatever took its old id.
    ///
    /// # Errors
    ///
    /// [`AppError::BadRequest`] when a labelled id is not in `from`.
    pub fn remapped(mut self, from: &Schema, to: &Schema) -> Result<Self> {
        for field in &mut self.fields {
            let path = from.name_by_field_id(field.field_id).ok_or_else(|| {
                AppError::BadRequest(format!(
                    "Labels name field-id {}, which the request schema does not have.",
                    field.field_id
                ))
            })?;
            field.field_id = to
                .field_by_name(path)
                .map(|f| f.id)
                .ok_or_else(|| AppError::Internal(format!("created schema lost '{path}'")))?;
        }
        Ok(self)
    }

    /// The labels a reader of `schema` is served: fields it no longer has are
    /// left out. Iceberg never reuses a field-id, so a dropped field's label is
    /// inert — it is kept, and simply not shown.
    pub fn for_schema(&self, schema: &Schema) -> Self {
        Self {
            object_labels: self.object_labels.clone(),
            fields: self
                .fields
                .iter()
                .filter(|field| schema.field_by_id(field.field_id).is_some())
                .cloned()
                .collect(),
        }
    }

    /// Field-ids carrying a label `selector` matches.
    pub fn select<'a>(&'a self, selector: &'a LabelSelector) -> impl Iterator<Item = i32> + 'a {
        self.fields
            .iter()
            .filter(move |field| selector.matches(&field.labels))
            .map(|field| field.field_id)
    }

    /// A stable digest of the labels, for the ETag.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        Sha256::digest(bytes)
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

fn check_map(what: &str, labels: &BTreeMap<String, String>) -> Result<()> {
    if labels.len() > MAX_LABELS {
        return Err(AppError::BadRequest(format!(
            "{what} carries {} labels; the limit is {MAX_LABELS}.",
            labels.len()
        )));
    }
    for (key, value) in labels {
        if key.trim().is_empty() {
            return Err(AppError::BadRequest(format!(
                "{what} has an empty label key."
            )));
        }
        if key.len() > MAX_LABEL_LEN || value.len() > MAX_LABEL_LEN {
            return Err(AppError::BadRequest(format!(
                "{what}: label '{key}' is longer than {MAX_LABEL_LEN} bytes."
            )));
        }
        if key.chars().chain(value.chars()).any(char::is_control) {
            return Err(AppError::BadRequest(format!(
                "{what}: label '{key}' contains a control character."
            )));
        }
    }
    Ok(())
}

/// One entry of a `@mask_label` annotation: `key`, or `key=value`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LabelSelector {
    /// The label key a field must carry.
    pub key: String,
    /// The value it must have; any value when absent.
    pub value: Option<String>,
}

impl LabelSelector {
    /// Parses `key` or `key=value`, trimmed. `None` for an empty entry.
    pub fn parse(entry: &str) -> Option<Self> {
        let entry = entry.trim();
        let (key, value) = match entry.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim().to_string())),
            None => (entry, None),
        };
        (!key.is_empty()).then(|| Self {
            key: key.to_string(),
            value,
        })
    }

    /// Whether `labels` carries this selector's key, with its value if it names one.
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        labels
            .get(&self.key)
            .is_some_and(|v| self.value.as_ref().is_none_or(|want| want == v))
    }
}

impl std::fmt::Display for LabelSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.value {
            Some(value) => write!(f, "{}={value}", self.key),
            None => f.write_str(&self.key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{NestedField, PrimitiveType, StructType, Type};

    fn schema(first_id: i32) -> Schema {
        Schema::builder()
            .with_fields(vec![
                NestedField::required(first_id, "id", Type::Primitive(PrimitiveType::Long)).into(),
                NestedField::optional(
                    first_id + 1,
                    "user",
                    Type::Struct(StructType::new(vec![
                        NestedField::optional(
                            first_id + 2,
                            "ssn",
                            Type::Primitive(PrimitiveType::String),
                        )
                        .into(),
                    ])),
                )
                .into(),
            ])
            .build()
            .unwrap()
    }

    fn pii(field_id: i32) -> Labels {
        Labels {
            object_labels: BTreeMap::new(),
            fields: vec![FieldLabels {
                field_id,
                labels: BTreeMap::from([("classification".into(), "pii".into())]),
            }],
        }
    }

    /// The catalog renumbers a created schema; the label follows the column.
    #[test]
    fn a_created_tables_labels_follow_the_column_not_the_id() {
        let remapped = pii(12).remapped(&schema(10), &schema(1)).unwrap();
        assert_eq!(
            remapped.fields[0].field_id, 3,
            "user.ssn is id 3 once created"
        );
    }

    #[test]
    fn a_label_on_a_field_the_schema_lacks_is_refused() {
        assert!(pii(99).validated(&schema(1)).is_err());
        assert!(pii(99).remapped(&schema(1), &schema(1)).is_err());
    }

    /// Labels ride on every load, so their size is bounded where they enter.
    #[test]
    fn oversized_or_control_character_labels_are_refused() {
        let with = |labels: BTreeMap<String, String>| Labels {
            object_labels: labels,
            fields: vec![],
        };
        let many = (0..=MAX_LABELS).map(|i| (format!("k{i}"), String::new()));
        assert!(with(many.collect()).validated(&schema(1)).is_err());
        let long = BTreeMap::from([("k".into(), "v".repeat(MAX_LABEL_LEN + 1))]);
        assert!(with(long).validated(&schema(1)).is_err());
        let control = BTreeMap::from([("k".into(), "a\nb".into())]);
        assert!(with(control).validated(&schema(1)).is_err());
        let fine = BTreeMap::from([("k".into(), "v".repeat(MAX_LABEL_LEN))]);
        assert!(with(fine).validated(&schema(1)).is_ok());
    }

    #[test]
    fn a_selector_matches_by_key_or_by_key_and_value() {
        let labels = BTreeMap::from([("classification".to_string(), "pii".to_string())]);
        assert!(
            LabelSelector::parse("classification")
                .unwrap()
                .matches(&labels)
        );
        assert!(
            LabelSelector::parse(" classification = pii ")
                .unwrap()
                .matches(&labels)
        );
        assert!(
            !LabelSelector::parse("classification=public")
                .unwrap()
                .matches(&labels)
        );
        assert!(LabelSelector::parse(" = pii").is_none());
    }

    #[test]
    fn the_wire_shape_is_the_specs() {
        let json = serde_json::to_value(pii(3)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"fields": [{"field-id": 3, "labels": {"classification": "pii"}}]})
        );
    }
}

//! The Iceberg REST spec's JSON predicate, as a type this catalog can use.
//!
//! One grammar, two callers: the filter a client sends to
//! [`planTableScan`](crate::catalog::v1::plan), and the row filter a Cedar
//! policy attaches to a permit. Both are the spec's `Predicate` JSON, so a
//! policy author writes the same expressions an engine does, and the planner
//! composes the two by conjunction without translating between dialects.
//!
//! # Why a policy filter is JSON and not SQL
//!
//! It has to be *applied*, and Rustberg implements no SQL dialect. The spec's JSON
//! expression is defined, already parsed here, and what an engine's own filter
//! arrives as.
//!
//! # Unsupported is widened, malformed is refused
//!
//! The two are different failures and get different answers.
//!
//! A sub-expression this catalog cannot *bind* — a transform term, a function
//! application, an operator from a newer spec — is
//! **widened away** rather than refused: it contributes nothing to pruning, so
//! the result is a superset of what the predicate selects. Dropping it outright
//! would be the dangerous version, because pruning against a predicate nobody
//! wrote selects *too few* files.
//!
//! Widening is polarity-aware, and that is the whole correctness argument. Under
//! an even number of negations an unbindable term becomes `AlwaysTrue`; under an
//! odd number it becomes `AlwaysFalse`, so `NOT(unbindable)` widens to "match
//! everything" rather than collapsing to "match nothing".
//!
//! A sub-expression that is *malformed* — a column the table does not have, a
//! literal that does not fit its column's type, a missing operand — is an error.
//! Widening those would turn a typo into a silent full scan.
//!
//! # A policy filter never widens
//!
//! That argument holds for a filter the *client* sent, where a superset is safe:
//! the engine applies the predicate itself, so extra files cost time and not
//! correctness.
//!
//! It inverts for a Cedar `@row_filter`, which is a restriction. A superset is a
//! *weaker* restriction, and an unbindable term widening to `AlwaysTrue` turns
//! `@row_filter("region = 'EU'")` into no filter at all, silently, at the moment
//! it was supposed to bite.
//!
//! So the two callers parse with different strictness. A policy filter that
//! cannot be bound to *this* table is refused, exactly like one naming a column
//! the table does not have. Load-time validation cannot catch it — there is no
//! table in hand then, only a predicate shape.

use std::collections::{BTreeSet, HashSet};

use iceberg::expr::{Predicate, Reference};
use iceberg::spec::{
    Datum, Literal, NestedFieldRef, PrimitiveLiteral, PrimitiveType, Schema, TableMetadata,
    Transform, Type,
};
use iceberg::{Error, ErrorKind, Result};
use serde_json::{Map, Value, json};

/// How a filter's column names are matched against the schema: the wire's
/// `case-sensitive` flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaseSensitivity {
    /// Names must match exactly. The Iceberg default.
    #[default]
    Sensitive,
    /// Names match ignoring case.
    Insensitive,
}

impl CaseSensitivity {
    /// From the boolean the wire carries.
    pub const fn from_flag(case_sensitive: bool) -> Self {
        if case_sensitive {
            Self::Sensitive
        } else {
            Self::Insensitive
        }
    }

    /// The field a *client* names, by its own flag.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::DataInvalid`] when the schema has no such column, or several
    /// that differ only in case.
    pub fn resolve(self, schema: &Schema, name: &str) -> Result<i32> {
        let ids = match self {
            Self::Sensitive => schema.field_id_by_name(name).into_iter().collect(),
            Self::Insensitive => matching_ids(schema, name),
        };
        only(&ids, name)
    }
}

/// The ids `name` may mean in one schema: the exact match, else every column
/// differing only in case.
fn matching_ids(schema: &Schema, name: &str) -> BTreeSet<i32> {
    if let Some(id) = schema.field_id_by_name(name) {
        return BTreeSet::from([id]);
    }
    let Some(field) = schema.field_by_name_case_insensitive(name) else {
        return BTreeSet::new();
    };
    let lowercase = name.to_lowercase();
    schema
        .field_id_to_name_map()
        .iter()
        .filter(|(_, candidate)| candidate.to_lowercase() == lowercase)
        .map(|(id, _)| *id)
        .chain([field.id])
        .collect()
}

/// The single id a name resolved to.
fn only(ids: &BTreeSet<i32>, name: &str) -> Result<i32> {
    match ids.len() {
        1 => Ok(ids.first().copied().unwrap_or_default()),
        0 => Err(invalid(format!("this table has no column '{name}'"))),
        _ => Err(invalid(format!(
            "'{name}' may mean any of {} columns; name one by field id",
            ids.len()
        ))),
    }
}

/// A table's columns as *policy* names them: across every schema it has had.
///
/// A policy names a column, and a commit may rename one. Read against the
/// current schema alone, renaming `ssn` away and adding a new `ssn` moves the
/// restriction to an empty column and uncovers the data.
#[derive(Debug, Clone)]
pub struct ColumnHistory<'a> {
    current: &'a Schema,
    schemas: Vec<&'a Schema>,
}

impl<'a> From<&'a TableMetadata> for ColumnHistory<'a> {
    fn from(metadata: &'a TableMetadata) -> Self {
        Self {
            current: metadata.current_schema(),
            schemas: metadata.schemas_iter().map(AsRef::as_ref).collect(),
        }
    }
}

/// A table that has had one schema.
impl<'a> From<&'a Schema> for ColumnHistory<'a> {
    fn from(schema: &'a Schema) -> Self {
        Self {
            current: schema,
            schemas: vec![schema],
        }
    }
}

impl<'a> ColumnHistory<'a> {
    /// Every schema the table has had, the current one included.
    pub fn schemas(&self) -> impl Iterator<Item = &'a Schema> + '_ {
        self.schemas.iter().copied()
    }

    /// The field with this id, as the current schema has it or the last schema
    /// that did.
    pub fn field(&self, id: i32) -> Option<&'a NestedFieldRef> {
        self.current
            .field_by_id(id)
            .or_else(|| self.schemas.iter().rev().find_map(|s| s.field_by_id(id)))
    }

    /// The full name of that field.
    pub fn name(&self, id: i32) -> String {
        self.current
            .name_by_field_id(id)
            .or_else(|| {
                self.schemas
                    .iter()
                    .rev()
                    .find_map(|s| s.name_by_field_id(id))
            })
            .map_or_else(|| format!("#{id}"), str::to_string)
    }

    /// Every field that carried `name` in any schema: what a mask withholds.
    pub fn carriers(&self, name: &str) -> BTreeSet<i32> {
        self.schemas()
            .flat_map(|schema| matching_ids(schema, name))
            .collect()
    }

    /// The one live field `name` restricts, for a row filter.
    ///
    /// Two live carriers leave open which one the policy meant, and guessing
    /// wrong lifts the restriction, so that is an error.
    fn restricted(&self, name: &str) -> Result<i32> {
        let mut ids = self.carriers(name);
        ids.retain(|id| self.current.field_by_id(*id).is_some());
        only(&ids, name)
    }
}

/// The schema a scan reads a snapshot's files with, and what cannot be pruned
/// by there.
///
/// `iceberg` compares a filter with a file's bounds and partition values, and for
/// some columns that comparison answers wrongly: rows go missing, or a file a
/// policy withholds is handed out. A comparison on one of those decides nothing —
/// the files come back and the residual sorts the rows — and a restriction on one
/// is graded cooperative. Pruning and grading both ask here, so a file cannot be
/// handed out under a grade that says it was withheld.
#[derive(Debug, Clone)]
pub struct ScanSchema<'a> {
    schema: &'a Schema,
    /// Columns whose type was promoted. Older manifests hold their bounds in the
    /// old type, and values of two types compare as unordered and unequal.
    retyped: HashSet<i32>,
    /// Sources of a `truncate` partition.
    truncated: HashSet<i32>,
    /// Required fields somewhere under an optional struct: null whenever the
    /// struct is, which binding does not see.
    null_with_parent: HashSet<i32>,
}

/// A schema on its own, whose columns can all be pruned by.
impl<'a> From<&'a Schema> for ScanSchema<'a> {
    fn from(schema: &'a Schema) -> Self {
        fn walk(structure: &iceberg::spec::StructType, optional: bool, out: &mut HashSet<i32>) {
            for field in structure.fields() {
                if optional && field.required {
                    out.insert(field.id);
                }
                if let Type::Struct(nested) = field.field_type.as_ref() {
                    walk(nested, optional || !field.required, out);
                }
            }
        }
        let mut null_with_parent = HashSet::new();
        walk(schema.as_struct(), false, &mut null_with_parent);
        Self {
            schema,
            retyped: HashSet::new(),
            truncated: HashSet::new(),
            null_with_parent,
        }
    }
}

impl<'a> ScanSchema<'a> {
    /// `schema`, as one of `metadata`'s.
    pub fn new(schema: &'a Schema, metadata: &TableMetadata) -> Self {
        let retyped = |id: &i32| {
            let own = schema.field_by_id(*id).map(|field| &field.field_type);
            metadata.schemas_iter().any(|other| {
                other
                    .field_by_id(*id)
                    .is_some_and(|field| own.is_some_and(|own| **own != *field.field_type))
            })
        };
        Self {
            retyped: schema
                .field_id_to_name_map()
                .keys()
                .copied()
                .filter(retyped)
                .collect(),
            truncated: metadata
                .partition_specs_iter()
                .flat_map(|spec| spec.fields())
                .filter(|field| matches!(field.transform, Transform::Truncate(_)))
                .map(|field| field.source_id)
                .collect(),
            ..Self::from(schema)
        }
    }

    /// Whether comparing files with this leaf says which of them can match.
    fn prunes(&self, node: &Node) -> bool {
        let (id, literals) = match node {
            Node::Unary(kind, id) => {
                if kind.ends_with("null") && self.null_with_parent.contains(id) {
                    return false;
                }
                (id, [].as_slice())
            }
            Node::Compare(_, id, literal) => (id, std::slice::from_ref(literal)),
            Node::Set(_, id, literals) => (id, literals.as_slice()),
            Node::Constant(_) | Node::And(..) | Node::Or(..) | Node::Not(_) => return true,
        };
        // A decimal loses its scale under `truncate` and a binary value has no
        // truncation at all; a string is measured in bytes against a width in
        // characters.
        let truncates = |literal: &Datum| match literal.literal() {
            PrimitiveLiteral::Int128(_) | PrimitiveLiteral::Binary(_) => false,
            PrimitiveLiteral::String(text) => text.is_ascii(),
            _ => true,
        };
        !self.retyped.contains(id)
            && (!self.truncated.contains(id) || literals.iter().all(truncates))
    }
}

/// A `DataInvalid` error, which the REST layer maps to `400`.
fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::DataInvalid, message.into())
}

/// The value of a pair of hex digits.
///
/// Over bytes and digit by digit: slicing a `str` panics inside a multi-byte
/// character, and `from_str_radix` reads `+f` as a number.
pub(crate) fn hex_byte(pair: &[u8]) -> Option<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    match pair {
        [high, low] => u8::try_from(digit(*high)? * 16 + digit(*low)?).ok(),
        _ => None,
    }
}

/// Decodes hex, which is how the spec spells a binary single value.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] for anything that is not an even number of hex
/// digits.
fn from_hex(text: &str) -> Result<Vec<u8>> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            hex_byte(pair)
                .ok_or_else(|| invalid("a binary literal must be an even number of hex digits"))
        })
        .collect()
}

/// What happens to a term this catalog cannot bind.
///
/// See the module docs: the answer depends entirely on whether the predicate is
/// a *request* or a *restriction*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strictness {
    /// Widen it. For a filter the client sent, where a superset is safe.
    Widen,
    /// Refuse it. For a policy `@row_filter`, where a superset is a weakened
    /// restriction and therefore a security failure.
    Bindable,
}

/// A filter whose column references are field ids and whose literals are typed.
///
/// Read once and used everywhere: the predicate a scan prunes by and the form
/// `read-restrictions` publishes are both derived from this, so they cannot
/// disagree about what a filter means.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter(Node);

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Constant(bool),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    Not(Box<Node>),
    /// `is-null` and its relatives.
    Unary(String, i32),
    /// A comparison against one literal.
    Compare(String, i32, Datum),
    /// `in` and `not-in`.
    Set(String, i32, Vec<Datum>),
}

impl Filter {
    /// Reads a **client's** filter against `schema`, widening what it cannot
    /// bind.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::DataInvalid`] naming what was malformed.
    pub fn request(json: &Value, schema: &Schema, case: CaseSensitivity) -> Result<Self> {
        Binder {
            schema,
            resolve: &|name| case.resolve(schema, name),
            strictness: Strictness::Widen,
        }
        .node(json, true)
        .map(Self)
    }

    /// Reads a **policy's** filter for one table, refusing what it cannot bind.
    ///
    /// Names resolve through the table's schema history and never through the
    /// client's `case-sensitive` flag: a restriction does not depend on how it
    /// is asked about.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::DataInvalid`] naming what was wrong, including a term a
    /// client's filter would have widened.
    pub fn policy(json: &Value, columns: &ColumnHistory<'_>) -> Result<Self> {
        Binder {
            schema: columns.current,
            resolve: &|name| columns.restricted(name),
            strictness: Strictness::Bindable,
        }
        .node(json, true)
        .map(Self)
    }

    /// The leaves of the expression.
    fn leaves(&self) -> Vec<&Node> {
        fn walk<'n>(node: &'n Node, out: &mut Vec<&'n Node>) {
            match node {
                Node::And(left, right) | Node::Or(left, right) => {
                    walk(left, out);
                    walk(right, out);
                }
                Node::Not(child) => walk(child, out),
                leaf => out.push(leaf),
            }
        }
        let mut out = Vec::new();
        walk(&self.0, &mut out);
        out
    }

    /// The ids of every column the filter reads.
    pub fn field_ids(&self) -> BTreeSet<i32> {
        self.leaves()
            .into_iter()
            .filter_map(Node::field_id)
            .collect()
    }

    /// The ids of the columns it reads that decide nothing about the files of
    /// `scan`.
    pub fn unpruned_ids(&self, scan: &ScanSchema<'_>) -> BTreeSet<i32> {
        self.leaves()
            .into_iter()
            .filter(|leaf| !scan.prunes(leaf))
            .filter_map(Node::field_id)
            .collect()
    }

    /// The predicate over the files `scan` reads.
    ///
    /// A column that schema does not have, or has in a type the literal cannot
    /// be compared with, is widened: pruning by it would be a guess.
    pub fn widened_predicate(&self, scan: &ScanSchema<'_>) -> Predicate {
        // `None` is the strict answer only.
        project(&self.0, scan, true, Strictness::Widen).unwrap_or(Predicate::AlwaysTrue)
    }

    /// The same, or `None` when any column cannot be read there — for a
    /// restriction, which must not be widened.
    ///
    /// A column that is there and cannot be pruned by is widened here too: its
    /// files hold rows the restriction permits. [`Self::unpruned_ids`] names it,
    /// which keeps the grade from claiming otherwise.
    pub fn exact_predicate(&self, scan: &ScanSchema<'_>) -> Option<Predicate> {
        project(&self.0, scan, true, Strictness::Bindable)
    }

    /// The filter in the spec's current grammar, with every reference an
    /// `IdReference`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::DataInvalid`] for a literal with no JSON form.
    pub fn to_json(&self) -> Result<Value> {
        fn reference(id: i32) -> Value {
            json!({ "type": "reference", "id": id })
        }
        fn literal(datum: &Datum) -> Result<Value> {
            let ty = Type::Primitive(datum.data_type().clone());
            single_value_json(datum.clone().into(), &ty)
        }
        fn walk(node: &Node) -> Result<Value> {
            Ok(match node {
                Node::Constant(value) => Value::Bool(*value),
                Node::And(left, right) => {
                    json!({ "type": "and", "left": walk(left)?, "right": walk(right)? })
                }
                Node::Or(left, right) => {
                    json!({ "type": "or", "left": walk(left)?, "right": walk(right)? })
                }
                Node::Not(child) => json!({ "type": "not", "child": walk(child)? }),
                Node::Unary(kind, id) => json!({ "type": kind, "child": reference(*id) }),
                Node::Compare(kind, id, datum) => json!({
                    "type": kind,
                    "left": reference(*id),
                    "right": { "type": "literal", "value": literal(datum)? }
                }),
                Node::Set(kind, id, datums) => json!({
                    "type": kind,
                    "child": reference(*id),
                    "values": datums.iter().map(literal).collect::<Result<Vec<_>>>()?
                }),
            })
        }
        walk(&self.0)
    }
}

impl Node {
    /// The column a leaf reads.
    fn field_id(&self) -> Option<i32> {
        match self {
            Self::Unary(_, id) | Self::Compare(_, id, _) | Self::Set(_, id, _) => Some(*id),
            _ => None,
        }
    }
}

/// Names one node's columns as `scan` does. `None` only under
/// [`Strictness::Bindable`].
fn project(
    node: &Node,
    scan: &ScanSchema<'_>,
    positive: bool,
    strictness: Strictness,
) -> Option<Predicate> {
    let schema = scan.schema;
    let constant = |value| {
        if value {
            Predicate::AlwaysTrue
        } else {
            Predicate::AlwaysFalse
        }
    };
    let comparable = |id: i32, datums: &[Datum]| {
        let field = schema.field_by_id(id)?;
        let datums = datums
            .iter()
            .map(|datum| datum.clone().to(&field.field_type))
            .collect::<Result<Vec<_>>>()
            .ok()?;
        Some((Reference::new(schema.name_by_field_id(id)?), datums))
    };

    let leaf = match node {
        Node::Constant(value) => return Some(constant(*value)),
        Node::And(left, right) => {
            return Some(
                project(left, scan, positive, strictness)?
                    .and(project(right, scan, positive, strictness)?),
            );
        }
        Node::Or(left, right) => {
            return Some(
                project(left, scan, positive, strictness)?
                    .or(project(right, scan, positive, strictness)?),
            );
        }
        Node::Not(child) => return Some(project(child, scan, !positive, strictness)?.negate()),
        Node::Unary(kind, id) => comparable(*id, &[]).map(|(column, _)| match kind.as_str() {
            "is-null" => column.is_null(),
            "not-null" => column.is_not_null(),
            "is-nan" => column.is_nan(),
            _ => column.is_not_nan(),
        }),
        Node::Compare(kind, id, datum) => comparable(*id, std::slice::from_ref(datum))
            .and_then(|(column, mut datums)| Some((column, datums.pop()?)))
            .map(|(column, datum)| match kind.as_str() {
                "lt" => column.less_than(datum),
                "lt-eq" => column.less_than_or_equal_to(datum),
                "gt" => column.greater_than(datum),
                "gt-eq" => column.greater_than_or_equal_to(datum),
                "eq" => column.equal_to(datum),
                "not-eq" => column.not_equal_to(datum),
                "starts-with" => column.starts_with(datum),
                _ => column.not_starts_with(datum),
            }),
        Node::Set(kind, id, datums) => {
            comparable(*id, datums).map(|(column, datums)| match kind.as_str() {
                "in" => column.is_in(datums),
                _ => column.is_not_in(datums),
            })
        }
    };
    match leaf {
        Some(predicate) if scan.prunes(node) => Some(predicate),
        Some(_) => Some(constant(positive)),
        None => (strictness == Strictness::Widen).then(|| constant(positive)),
    }
}

/// Reads the JSON grammar, resolving names one way and treating what it cannot
/// bind one way.
struct Binder<'a> {
    /// Types the literals.
    schema: &'a Schema,
    resolve: &'a dyn Fn(&str) -> Result<i32>,
    strictness: Strictness,
}

impl Binder<'_> {
    /// The constant an unbindable sub-expression widens to, given its polarity —
    /// or an error, when the filter is a restriction that must not be weakened.
    fn widen(&self, positive: bool, what: &str) -> Result<Node> {
        match self.strictness {
            Strictness::Widen => Ok(Node::Constant(positive)),
            Strictness::Bindable => Err(invalid(format!(
                "{what} cannot be bound by this catalog. In a filter that catalog is free to \
                 widen; in a policy row filter widening would remove the restriction, so it is \
                 refused instead."
            ))),
        }
    }

    /// The column an operand names, or `None` for one that cannot be bound.
    fn column(&self, operand: Operand) -> Result<Option<&NestedFieldRef>> {
        let id = match operand {
            Operand::Named(name) => (self.resolve)(&name)?,
            Operand::Id(id) => id,
            Operand::Unbindable => return Ok(None),
        };
        let field = self.schema.field_by_id(id).ok_or_else(|| {
            invalid(format!(
                "the filter references field id {id}, which this table has no"
            ))
        })?;
        // A list, a map, a struct and anything inside a list or map holds no
        // single value per row to compare.
        if self.schema.accessor_by_field_id(id).is_none() {
            return Err(invalid(format!(
                "the filter compares '{}', which is not a primitive column",
                field.name
            )));
        }
        Ok(Some(field))
    }

    /// Reads one node, knowing whether it sits under an even number of
    /// negations.
    fn node(&self, json: &Value, positive: bool) -> Result<Node> {
        // A bare boolean is the current spelling; the `true`/`false` objects are
        // the deprecated one.
        if let Some(value) = json.as_bool() {
            return Ok(Node::Constant(value));
        }

        let object = json
            .as_object()
            .ok_or_else(|| invalid("a filter must be a boolean or an expression object"))?;
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("a filter expression needs a 'type'"))?;
        let unbindable = || self.widen(positive, &format!("the term of '{kind}'"));

        match kind {
            "true" => Ok(Node::Constant(true)),
            "false" => Ok(Node::Constant(false)),

            "and" | "or" => {
                let left = Box::new(self.node(child(object, "left")?, positive)?);
                let right = Box::new(self.node(child(object, "right")?, positive)?);
                Ok(if kind == "and" {
                    Node::And(left, right)
                } else {
                    Node::Or(left, right)
                })
            }

            "not" => Ok(Node::Not(Box::new(
                self.node(child(object, "child")?, !positive)?,
            ))),

            "is-null" | "not-null" | "is-nan" | "not-nan" => {
                let Some(field) = self.column(operand_of(object)?)? else {
                    return unbindable();
                };
                // On a column that cannot hold a NaN the question is malformed
                // rather than false: answering it would let `not-nan` quietly
                // select every row.
                if kind.ends_with("nan")
                    && !matches!(
                        primitive_type(field)?,
                        PrimitiveType::Float | PrimitiveType::Double
                    )
                {
                    return Err(invalid(format!(
                        "'{kind}' applies to a float or double column, and '{}' is not one",
                        field.name
                    )));
                }
                Ok(Node::Unary(kind.to_string(), field.id))
            }

            "lt" | "lt-eq" | "gt" | "gt-eq" | "eq" | "not-eq" | "starts-with"
            | "not-starts-with" => {
                let Some(field) = self.column(comparison_operand_of(object)?)? else {
                    return unbindable();
                };
                if kind.ends_with("starts-with") && primitive_type(field)? != PrimitiveType::String
                {
                    return Err(invalid(format!(
                        "'{kind}' applies to a string column, and '{}' is not one",
                        field.name
                    )));
                }
                let value = object
                    .get("right")
                    .or_else(|| object.get("value"))
                    .ok_or_else(|| invalid(format!("comparison '{kind}' needs a value")))?;
                Ok(Node::Compare(
                    kind.to_string(),
                    field.id,
                    parse_literal(value, field)?,
                ))
            }

            "in" | "not-in" => {
                let Some(field) = self.column(operand_of(object)?)? else {
                    return unbindable();
                };
                let values = object
                    .get("values")
                    .ok_or_else(|| invalid(format!("'{kind}' needs 'values'")))?;
                Ok(Node::Set(
                    kind.to_string(),
                    field.id,
                    parse_literals(values, field)?,
                ))
            }

            // An operator from a newer spec, or one this catalog does not read.
            // Widened rather than refused, so a client using a newer grammar
            // still gets correct — if less pruned — results.
            other => {
                tracing::debug!(
                    operator = other,
                    "a filter expression this catalog cannot bind"
                );
                self.widen(positive, &format!("the operator '{other}'"))
            }
        }
    }
}

/// The spec's single-value JSON form of a literal, by its declared type.
///
/// `iceberg`'s encoder is used where it can be. It panics on a date, time or
/// timestamp outside the calendar's range and on a fractional `timestamptz`
/// before 1970, and refuses a value written before its column was promoted.
/// These literals come from manifests an engine wrote, and a release build
/// aborts on a panic.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] for a value that has no such form.
pub(crate) fn single_value_json(literal: Literal, ty: &Type) -> Result<Value> {
    use PrimitiveType as P;

    let (Literal::Primitive(value), Type::Primitive(primitive)) = (&literal, ty) else {
        return literal.try_into_json(ty);
    };

    let representable = match (value, primitive) {
        (PrimitiveLiteral::Int(days), P::Date) => {
            chrono::DateTime::from_timestamp(i64::from(*days) * 86_400, 0).is_some()
        }
        (PrimitiveLiteral::Long(micros), P::Time) => (0..86_400_000_000).contains(micros),
        (PrimitiveLiteral::Long(micros), P::Timestamp | P::Timestamptz) => {
            chrono::DateTime::from_timestamp_micros(*micros).is_some()
        }
        _ => true,
    };
    if !representable {
        return Err(invalid(format!(
            "a {primitive} value is outside the range a calendar date can express"
        )));
    }

    let zoned = |naive: P| -> Result<Value> {
        let text = literal.clone().try_into_json(&Type::Primitive(naive))?;
        Ok(json!(format!(
            "{}+00:00",
            text.as_str().unwrap_or_default()
        )))
    };
    match (value, primitive) {
        (_, P::Timestamptz) => zoned(P::Timestamp),
        (_, P::TimestamptzNs) => zoned(P::TimestampNs),
        (PrimitiveLiteral::Int(value), P::Long) => Ok(json!(value)),
        (PrimitiveLiteral::Float(value), P::Double) => Ok(json!(value.0)),
        _ => literal.try_into_json(ty),
    }
}

/// One named child of an expression object.
fn child<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    object
        .get(name)
        .ok_or_else(|| invalid(format!("a filter expression needs '{name}'")))
}

/// What a filter operand refers to.
///
/// The spec has two reference forms and deprecated a third. A `NamedReference`
/// carries a column name; an `IdReference` carries a **field id**, which is the
/// form `read-restrictions` mandates and the one the spec now prefers
/// everywhere, because an id survives a column rename. Both bind. A transform or
/// a function application does not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Operand {
    /// A column, by name.
    Named(String),
    /// A column, by field id.
    Id(i32),
    /// Well-formed, but naming something this catalog cannot bind — a transform
    /// or a function application. A request widens it; see the module docs.
    Unbindable,
}

impl Operand {
    /// Whether this operand can be bound to a column at all, without a schema in
    /// hand. Used at policy load, where there is no table yet.
    const fn is_bindable(&self) -> bool {
        !matches!(self, Self::Unbindable)
    }
}

/// The operand of a `child`/`term` form expression.
fn operand_of(object: &Map<String, Value>) -> Result<Operand> {
    let operand = object
        .get("child")
        .or_else(|| object.get("term"))
        .ok_or_else(|| invalid("a filter expression needs an operand".to_string()))?;
    reference_operand(operand)
}

/// The operand on a comparison's left-hand side.
fn comparison_operand_of(object: &Map<String, Value>) -> Result<Operand> {
    let operand = object
        .get("left")
        .or_else(|| object.get("term"))
        .ok_or_else(|| invalid("a comparison needs a left-hand side".to_string()))?;
    reference_operand(operand)
}

/// Reads an operand out of a term or reference.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] when the operand is not an operand at all, or is a
/// reference carrying neither a name nor a usable field id.
fn reference_operand(value: &Value) -> Result<Operand> {
    if let Some(name) = value.as_str() {
        return Ok(Operand::Named(name.to_string()));
    }

    let object = value.as_object().ok_or_else(|| {
        invalid("a filter operand must be a field name or a reference".to_string())
    })?;

    match object.get("type").and_then(Value::as_str) {
        Some("reference") => {
            if let Some(name) = object.get("name").and_then(Value::as_str) {
                return Ok(Operand::Named(name.to_string()));
            }
            let id = object
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| invalid("a reference needs a 'name' or an 'id'".to_string()))?;
            i32::try_from(id)
                .map(Operand::Id)
                .map_err(|_| invalid(format!("field id {id} is out of range")))
        }
        Some("transform") | Some("apply") => Ok(Operand::Unbindable),
        _ => Err(invalid(
            "a filter operand must be a field name or a reference".to_string(),
        )),
    }
}

/// Reads one literal, typed by the column it is compared against.
fn parse_literal(value: &Value, field: &NestedFieldRef) -> Result<Datum> {
    let primitive = primitive_type(field)?;

    // A typed literal object carries its own value; the rest is a bare value.
    if let Some(object) = value.as_object()
        && object.get("type").and_then(Value::as_str) == Some("literal")
    {
        let inner = object
            .get("value")
            .ok_or_else(|| invalid("a literal object needs a 'value'".to_string()))?;
        return datum_from_json(inner, &primitive);
    }

    datum_from_json(value, &primitive)
}

/// Reads a set of literals, in either the bare-array or typed-object form.
fn parse_literals(value: &Value, field: &NestedFieldRef) -> Result<Vec<Datum>> {
    let primitive = primitive_type(field)?;

    let values = if let Some(array) = value.as_array() {
        array
    } else if let Some(object) = value.as_object() {
        object
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("a literals object needs 'values'".to_string()))?
    } else {
        return Err(invalid(
            "a set predicate's values must be an array".to_string(),
        ));
    };

    values
        .iter()
        .map(|value| datum_from_json(value, &primitive))
        .collect()
}

/// The primitive type of a field a filter may compare against.
fn primitive_type(field: &NestedFieldRef) -> Result<PrimitiveType> {
    match field.field_type.as_ref() {
        Type::Primitive(primitive) => Ok(primitive.clone()),
        _ => Err(invalid(format!(
            "the filter compares '{}', which is not a primitive column",
            field.name
        ))),
    }
}

/// Nanoseconds since the epoch, from the spec's local-time timestamp string.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] for text that is not a timestamp, or one outside
/// the range nanoseconds can express (roughly 1677–2262).
fn nanos_from_naive(text: &str) -> Result<i64> {
    text.parse::<chrono::NaiveDateTime>()
        .map_err(|e| invalid(format!("a timestamp_ns literal is not a timestamp: {e}")))?
        .and_utc()
        .timestamp_nanos_opt()
        .ok_or_else(|| invalid("a timestamp_ns literal is outside the range nanoseconds hold"))
}

/// The same, for the offset-carrying form a `timestamptz_ns` literal takes.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] for text that is not an RFC 3339 timestamp, or one
/// outside the range nanoseconds can express.
fn nanos_from_offset(text: &str) -> Result<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .map_err(|e| invalid(format!("a timestamptz_ns literal is not a timestamp: {e}")))?
        .timestamp_nanos_opt()
        .ok_or_else(|| invalid("a timestamptz_ns literal is outside the range nanoseconds hold"))
}

/// Builds a typed [`Datum`] from the spec's single-value JSON form.
///
/// Explicit per type rather than routed through a cast, because the two differ:
/// the spec spells a date as `"2023-01-01"` and a decimal as a string, and a
/// cast that guessed would accept one column's spelling for another's.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] when the value does not match the column's type.
fn datum_from_json(value: &Value, primitive: &PrimitiveType) -> Result<Datum> {
    let wrong = |expected: &str| {
        invalid(format!(
            "a filter literal for a {primitive} column must be {expected}, got {value}"
        ))
    };

    match primitive {
        PrimitiveType::Boolean => value
            .as_bool()
            .map(Datum::bool)
            .ok_or_else(|| wrong("a boolean")),
        PrimitiveType::Int => value
            .as_i64()
            .and_then(|v| i32::try_from(v).ok())
            .map(Datum::int)
            .ok_or_else(|| wrong("a 32-bit integer")),
        PrimitiveType::Long => value
            .as_i64()
            .map(Datum::long)
            .ok_or_else(|| wrong("an integer")),
        PrimitiveType::Float => value
            .as_f64()
            .map(|v| Datum::float(v as f32))
            .ok_or_else(|| wrong("a number")),
        PrimitiveType::Double => value
            .as_f64()
            .map(Datum::double)
            .ok_or_else(|| wrong("a number")),
        PrimitiveType::String => value
            .as_str()
            .map(Datum::string)
            .ok_or_else(|| wrong("a string")),
        PrimitiveType::Uuid => value
            .as_str()
            .ok_or_else(|| wrong("a UUID string"))
            .and_then(Datum::uuid_from_str),
        PrimitiveType::Date => match value {
            Value::String(text) => Datum::date_from_str(text),
            Value::Number(_) => value
                .as_i64()
                .and_then(|v| i32::try_from(v).ok())
                .map(Datum::date)
                .ok_or_else(|| wrong("a date string or a day count")),
            _ => Err(wrong("a date string or a day count")),
        },
        PrimitiveType::Time => value
            .as_str()
            .ok_or_else(|| wrong("a time string"))
            .and_then(Datum::time_from_str),
        PrimitiveType::Timestamp => match value {
            Value::String(text) => Datum::timestamp_from_str(text),
            Value::Number(_) => value
                .as_i64()
                .map(Datum::timestamp_micros)
                .ok_or_else(|| wrong("a timestamp string or microseconds")),
            _ => Err(wrong("a timestamp string or microseconds")),
        },
        PrimitiveType::Timestamptz => match value {
            Value::String(text) => Datum::timestamptz_from_str(text),
            Value::Number(_) => value
                .as_i64()
                .map(Datum::timestamptz_micros)
                .ok_or_else(|| wrong("a timestamp string or microseconds")),
            _ => Err(wrong("a timestamp string or microseconds")),
        },
        // The spec spells every timestamp as a string; the integer form is
        // accepted beside it for the same reason it is on the microsecond types
        // above — engines send it. `iceberg-rust` has no `_from_str` for the
        // nanosecond types, so the string is parsed here rather than refused,
        // which is what made `timestamp_ns` the one temporal column a filter
        // could not name the way the spec writes it.
        PrimitiveType::TimestampNs => match value {
            Value::String(text) => nanos_from_naive(text).map(Datum::timestamp_nanos),
            Value::Number(_) => value
                .as_i64()
                .map(Datum::timestamp_nanos)
                .ok_or_else(|| wrong("a timestamp string or nanoseconds")),
            _ => Err(wrong("a timestamp string or nanoseconds")),
        }
        .map_err(|_| wrong("a timestamp string or nanoseconds")),
        PrimitiveType::TimestamptzNs => match value {
            Value::String(text) => nanos_from_offset(text).map(Datum::timestamptz_nanos),
            Value::Number(_) => value
                .as_i64()
                .map(Datum::timestamptz_nanos)
                .ok_or_else(|| wrong("a timestamp string or nanoseconds")),
            _ => Err(wrong("a timestamp string or nanoseconds")),
        }
        .map_err(|_| wrong("a timestamp string or nanoseconds")),
        PrimitiveType::Decimal { .. } => value
            .as_str()
            .ok_or_else(|| wrong("a decimal string"))
            .and_then(Datum::decimal_from_str)
            .and_then(|datum| datum.to(&Type::Primitive(primitive.clone()))),
        PrimitiveType::Fixed(_) => value
            .as_str()
            .ok_or_else(|| wrong("a hex string"))
            .and_then(from_hex)
            .map(Datum::fixed),
        PrimitiveType::Binary => value
            .as_str()
            .ok_or_else(|| wrong("a hex string"))
            .and_then(from_hex)
            .map(Datum::binary),
    }
}

// ============================================================================
// Reading a predicate without a schema
// ============================================================================

/// Checks that `json` is a policy `@row_filter` this catalog will be able to
/// bind, without a table in hand.
///
/// Run when a policy set is loaded. A filter that cannot be read is a startup
/// failure, for the same reason a policy that does not typecheck is: a
/// restriction that silently does not apply is worse than one that refuses to
/// install.
///
/// # It asks the *policy* question, not the client one
///
/// A client's filter widens an operator it cannot bind; a policy's refuses one,
/// see [`Filter::policy`]. Checked only for shape, a misspelled
/// `"type": "equals"` would install cleanly and then deny every row of every
/// table.
///
/// So this refuses what the binder will refuse. The two remaining questions —
/// whether a column exists, and whether a literal fits it — are questions about
/// a *table*, and one policy covers tables that do not exist yet; those stay at
/// plan time, where there is a schema.
///
/// # Errors
///
/// [`ErrorKind::DataInvalid`] naming what could not be read, or what this
/// catalog cannot bind.
pub fn validate_policy_filter(json: &Value) -> Result<()> {
    if json.as_bool().is_some() {
        return Ok(());
    }

    let object = json
        .as_object()
        .ok_or_else(|| invalid("a predicate must be a boolean or an expression object"))?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("a predicate expression needs a 'type'"))?;

    /// Refuses a term the binder would refuse: one naming no column it can
    /// resolve, which is a transform or a function application. A reference by
    /// name or by field id binds, so neither reaches here.
    fn bindable_operand(operand: Operand, kind: &str) -> Result<()> {
        operand.is_bindable().then_some(()).ok_or_else(|| {
            invalid(format!(
                "the term of '{kind}' is a transform or a function application, neither of \
                 which this catalog can bind. In a client's filter that is widened away; in \
                 a policy row filter widening would remove the restriction, so it is \
                 refused."
            ))
        })
    }

    match kind {
        "true" | "false" => Ok(()),
        "and" | "or" => {
            validate_policy_filter(child(object, "left")?)?;
            validate_policy_filter(child(object, "right")?)
        }
        "not" => validate_policy_filter(child(object, "child")?),
        "is-null" | "not-null" | "is-nan" | "not-nan" => {
            bindable_operand(operand_of(object)?, kind)
        }
        "lt" | "lt-eq" | "gt" | "gt-eq" | "eq" | "not-eq" | "starts-with" | "not-starts-with" => {
            bindable_operand(comparison_operand_of(object)?, kind)?;
            object
                .get("right")
                .or_else(|| object.get("value"))
                .map(|_| ())
                .ok_or_else(|| invalid(format!("comparison '{kind}' needs a value")))
        }
        "in" | "not-in" => {
            bindable_operand(operand_of(object)?, kind)?;
            object
                .get("values")
                .map(|_| ())
                .ok_or_else(|| invalid(format!("'{kind}' needs 'values'")))
        }
        other => Err(invalid(format!(
            "'{other}' is not an operator this catalog binds. A client's filter widens one \
             away, which costs a superset of files; a policy row filter cannot, because a \
             weaker restriction is no restriction. Spell the filter with the operators in \
             the Iceberg REST `Expression` grammar."
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{NestedField, SchemaRef};
    use std::sync::Arc;

    /// A client's filter, as the predicate a scan over the same schema gets.
    fn parse_predicate(json: &Value, schema: &Schema, case: CaseSensitivity) -> Result<Predicate> {
        Ok(Filter::request(json, schema, case)?.widened_predicate(&schema.into()))
    }

    /// The same for a policy's.
    fn parse_policy_predicate(json: &Value, schema: &Schema) -> Result<Predicate> {
        Filter::policy(json, &ColumnHistory::from(schema))?
            .exact_predicate(&schema.into())
            .ok_or_else(|| invalid("not expressible over its own schema"))
    }

    fn schema() -> SchemaRef {
        Arc::new(
            Schema::builder()
                .with_fields(vec![
                    NestedField::required(1, "region", Type::Primitive(PrimitiveType::String))
                        .into(),
                    NestedField::optional(2, "count", Type::Primitive(PrimitiveType::Long)).into(),
                    NestedField::optional(3, "ts", Type::Primitive(PrimitiveType::Date)).into(),
                    NestedField::optional(4, "score", Type::Primitive(PrimitiveType::Double))
                        .into(),
                ])
                .build()
                .expect("schema builds"),
        )
    }

    fn parse(json: Value) -> Result<Predicate> {
        parse_predicate(&json, &schema(), CaseSensitivity::Sensitive)
    }

    /// The inversion: widening is right for a request and wrong for a
    /// restriction. An unbindable term in a `@row_filter` would become
    /// `AlwaysTrue` and remove the filter at the moment it was meant to bite.
    #[test]
    fn a_policy_filter_refuses_what_a_client_filter_widens() {
        let schema = schema();
        let unbindable = json!({
            "type": "eq",
            "term": { "type": "transform", "transform": "day", "term": "ts" },
            "value": 1
        });

        assert_eq!(
            parse_predicate(&unbindable, &schema, CaseSensitivity::Sensitive).unwrap(),
            Predicate::AlwaysTrue,
            "a client filter widens: a superset costs time, not correctness"
        );

        let err = parse_policy_predicate(&unbindable, &schema)
            .expect_err("a policy filter must refuse rather than widen");
        assert_eq!(err.kind(), ErrorKind::DataInvalid);
    }

    /// Refusal must reach a term nested anywhere, including under a negation
    /// where widening flips to `AlwaysFalse` and would silently select nothing.
    #[test]
    fn a_policy_filter_refuses_an_unbindable_term_at_any_depth() {
        let schema = schema();
        for filter in [
            json!({
                "type": "and",
                "left":  { "type": "eq", "term": "region", "value": "EU" },
                "right": { "type": "some-future-operator", "term": "region" }
            }),
            json!({
                "type": "not",
                "child": { "type": "some-future-operator", "term": "region" }
            }),
        ] {
            assert!(
                parse_policy_predicate(&filter, &schema).is_err(),
                "should have been refused: {filter}"
            );
        }
    }

    /// A policy filter this catalog *can* bind is parsed exactly as a client's
    /// is — strictness changes what happens to the unbindable, nothing else.
    #[test]
    fn a_bindable_policy_filter_parses_identically() {
        let schema = schema();
        let filter = json!({ "type": "eq", "term": "region", "value": "EU" });
        assert_eq!(
            parse_policy_predicate(&filter, &schema).unwrap(),
            parse_predicate(&filter, &schema, CaseSensitivity::Sensitive).unwrap()
        );
    }

    /// A term outside the grammar contributes nothing, so the plan is a
    /// superset. Dropping it instead would prune against a predicate nobody
    /// wrote and return too few files.
    #[test]
    fn an_unbindable_term_widens_to_everything() {
        let filter = json!({
            "type": "eq",
            "term": { "type": "transform", "transform": "day", "term": "ts" },
            "value": 1
        });
        assert_eq!(parse(filter).unwrap(), Predicate::AlwaysTrue);
    }

    /// The whole point of tracking polarity. Under one negation the widened
    /// value has to be `AlwaysFalse`, so that negating it yields "everything"
    /// rather than "nothing" — the direction that would drop real files.
    #[test]
    fn a_negated_unbindable_term_still_widens_to_everything() {
        let filter = json!({
            "type": "not",
            "child": {
                "type": "eq",
                "term": { "type": "transform", "transform": "day", "term": "ts" },
                "value": 1
            }
        });
        assert_eq!(parse(filter).unwrap(), Predicate::AlwaysTrue);
    }

    /// Two negations put the term back in positive position.
    #[test]
    fn double_negation_returns_to_positive_polarity() {
        let unbindable = json!({
            "type": "eq",
            "term": { "type": "transform", "transform": "day", "term": "ts" },
            "value": 1
        });
        let filter = json!({
            "type": "not",
            "child": { "type": "not", "child": unbindable }
        });
        assert_eq!(parse(filter).unwrap(), Predicate::AlwaysTrue);
    }

    /// A widened term inside a negated conjunction must not collapse the whole
    /// expression: `NOT(bindable AND unbindable)` still has to admit every file
    /// the bindable half would.
    #[test]
    fn widening_inside_a_negated_conjunction_stays_a_superset() {
        let filter = json!({
            "type": "not",
            "child": {
                "type": "and",
                "left":  { "type": "eq", "term": "region", "value": "EU" },
                "right": {
                    "type": "eq",
                    "term": { "type": "transform", "transform": "day", "term": "ts" },
                    "value": 1
                }
            }
        });
        assert_eq!(parse(filter).unwrap(), Predicate::AlwaysTrue);
    }

    /// A column the table does not have is a typo, not a newer grammar.
    /// Widening it would turn the typo into a silent full scan.
    #[test]
    fn an_unknown_column_is_refused_rather_than_widened() {
        let err = parse(json!({ "type": "eq", "term": "nope", "value": "x" })).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DataInvalid);
        assert!(err.to_string().contains("nope"));
    }

    /// The same rule as `an_unknown_column_is_refused_rather_than_widened`, for
    /// the operators that carry no literal.
    ///
    /// A unary predicate has nothing to type-check, so nothing else forces it to
    /// look the column up. It matters most for a `@row_filter`, whose promise is
    /// that a filter naming a column this table has not is *refused* — a
    /// restriction must never silently fail to apply.
    #[test]
    fn a_unary_predicate_on_an_unknown_column_is_an_error() {
        let schema = schema();
        for kind in ["is-null", "not-null", "is-nan", "not-nan"] {
            let filter = json!({ "type": kind, "term": "nope" });
            let err = parse_predicate(&filter, &schema, CaseSensitivity::Sensitive)
                .expect_err("an unknown column is a typo, not a newer grammar");
            assert_eq!(err.kind(), ErrorKind::DataInvalid);
            assert!(err.to_string().contains("nope"), "{kind}: {err}");

            parse_policy_predicate(&filter, &schema)
                .expect_err("a policy filter must refuse it too");
        }
    }

    /// Only a float or a double can be NaN. On any other column the question is
    /// malformed, and answering it `false` would let `not-nan` select every row
    /// of a column that cannot have one.
    #[test]
    fn a_nan_check_on_a_non_floating_column_is_refused() {
        let schema = schema();
        for kind in ["is-nan", "not-nan"] {
            let err = parse_predicate(
                &json!({ "type": kind, "term": "region" }),
                &schema,
                CaseSensitivity::Sensitive,
            )
            .expect_err("region is a string");
            assert_eq!(err.kind(), ErrorKind::DataInvalid);
            assert!(err.to_string().contains("region"), "{kind}: {err}");
        }
    }

    #[test]
    fn a_unary_predicate_on_a_known_column_still_binds() {
        assert!(parse(json!({ "type": "is-null", "term": "ts" })).is_ok());
        assert!(parse(json!({ "type": "not-null", "child": "region" })).is_ok());
        assert!(parse(json!({ "type": "is-nan", "term": "score" })).is_ok());
        assert!(parse(json!({ "type": "not-nan", "term": "score" })).is_ok());
    }

    #[test]
    fn a_literal_that_does_not_fit_its_column_is_refused() {
        let err =
            parse(json!({ "type": "eq", "term": "count", "value": "not-a-number" })).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DataInvalid);
    }

    /// `case-sensitive: false` is a request to bind by name ignoring case, and
    /// binding is what happens here. Read only in the scan builder, this path
    /// answers `400` for exactly the names the flag allows.
    #[test]
    fn case_insensitive_binding_matches_a_differently_cased_column() {
        let filter = json!({ "type": "eq", "term": "REGION", "value": "EU" });
        assert!(
            parse_predicate(&filter, &schema(), CaseSensitivity::Sensitive).is_err(),
            "the default binds exactly"
        );
        assert!(parse_predicate(&filter, &schema(), CaseSensitivity::Insensitive).is_ok());
    }

    #[test]
    fn a_bare_boolean_is_a_filter() {
        assert_eq!(parse(json!(true)).unwrap(), Predicate::AlwaysTrue);
        assert_eq!(parse(json!(false)).unwrap(), Predicate::AlwaysFalse);
    }

    /// The check a policy set is validated with at load. It knows nothing about
    /// tables, so it must accept a column no table has yet.
    #[test]
    fn policy_filter_validation_accepts_an_unknown_column_and_rejects_a_non_filter() {
        assert!(
            validate_policy_filter(&json!({ "type": "eq", "term": "whatever", "value": 1 }))
                .is_ok()
        );
        assert!(validate_policy_filter(&json!({ "type": "eq" })).is_err());
        assert!(validate_policy_filter(&json!("region = 'EU'")).is_err());
    }

    /// The gap this check exists to close. A `@row_filter` is parsed with
    /// [`Strictness::Bindable`], which refuses an operator it cannot bind — so
    /// accepting one at load meant a misspelled operator installed cleanly and
    /// then turned every plan against every table into a `403`, with the
    /// load-time check saying nothing.
    #[test]
    fn a_policy_filter_naming_an_unbindable_operator_is_refused_at_load() {
        let misspelled = json!({ "type": "equals", "term": "region", "value": "EU" });
        assert!(validate_policy_filter(&misspelled).is_err());

        // And the runtime binder agrees, which is the invariant: what installs
        // is exactly what binds.
        let schema = schema();
        assert!(parse_policy_predicate(&misspelled, &schema).is_err());
    }

    /// The same, for a *term* the binder cannot resolve to a column.
    #[test]
    fn a_policy_filter_over_a_transformed_term_is_refused_at_load() {
        let transformed = json!({
            "type": "eq",
            "term": { "type": "transform", "transform": "day", "term": "ts" },
            "value": 1
        });
        assert!(validate_policy_filter(&transformed).is_err());
        assert!(parse_policy_predicate(&transformed, &schema()).is_err());
    }

    /// The nanosecond timestamp types take the spec's string spelling, like
    /// their microsecond twins. Accepting only the integer made `timestamp_ns`
    /// the one temporal column a filter could not name the documented way.
    #[test]
    fn a_nanosecond_timestamp_literal_reads_the_spec_spelling() {
        let schema = Arc::new(
            Schema::builder()
                .with_fields(vec![
                    NestedField::optional(1, "ns", Type::Primitive(PrimitiveType::TimestampNs))
                        .into(),
                    NestedField::optional(2, "nstz", Type::Primitive(PrimitiveType::TimestamptzNs))
                        .into(),
                ])
                .build()
                .expect("schema builds"),
        );

        let from_string = |term: &str, value: &str| {
            parse_predicate(
                &json!({ "type": "eq", "term": term, "value": value }),
                &schema,
                CaseSensitivity::Sensitive,
            )
        };

        assert!(from_string("ns", "2024-01-01T00:00:00.000000001").is_ok());
        assert!(from_string("nstz", "2024-01-01T00:00:00.000000001+00:00").is_ok());

        // The integer form still works, because engines send it.
        assert!(
            parse_predicate(
                &json!({ "type": "eq", "term": "ns", "value": 1_700_000_000_000_000_000i64 }),
                &schema,
                CaseSensitivity::Sensitive,
            )
            .is_ok()
        );

        // And something that is neither is still a `400`.
        assert!(from_string("ns", "not a timestamp").is_err());
    }

    /// A client's filter is the other way round: the same two expressions widen
    /// rather than fail, because a superset of files costs time and not
    /// correctness.
    #[test]
    fn a_client_filter_still_widens_what_a_policy_filter_refuses() {
        let schema = schema();
        for filter in [
            json!({ "type": "equals", "term": "region", "value": "EU" }),
            json!({
                "type": "eq",
                "term": { "type": "transform", "transform": "day", "term": "ts" },
                "value": 1
            }),
        ] {
            assert_eq!(
                parse_predicate(&filter, &schema, CaseSensitivity::Sensitive).expect("widens"),
                Predicate::AlwaysTrue
            );
        }
    }
    /// An `IdReference` binds to its column. This is the form the spec prefers —
    /// `term` is deprecated — and the only form `read-restrictions` accepts, so a
    /// conforming client writes filters this way. Reading it as unbindable
    /// widened every such filter to `AlwaysTrue` and threw away all pruning: a
    /// full scan, correct but silently far slower, with nothing in the response
    /// to say why.
    #[test]
    fn a_comparison_by_field_id_binds() {
        let by_id = parse(json!({
            "type": "eq",
            "left": { "type": "reference", "id": 1 },
            "right": { "type": "literal", "value": "EU" }
        }))
        .expect("a field id binds");

        let by_name =
            parse(json!({ "type": "eq", "term": "region", "value": "EU" })).expect("a name binds");

        assert_eq!(
            format!("{by_id:?}"),
            format!("{by_name:?}"),
            "the two spellings must bind to the same predicate"
        );
    }

    /// A field id the schema does not have is the same mistake as a name it does
    /// not have, and gets the same answer.
    #[test]
    fn a_comparison_by_unknown_field_id_is_refused() {
        let refused = parse(json!({
            "type": "eq",
            "left": { "type": "reference", "id": 999 },
            "right": { "type": "literal", "value": "EU" }
        }));
        assert!(refused.is_err(), "an unknown field id must not bind");
    }

    /// A policy row filter written with field ids is bindable, so it is accepted
    /// at load.
    #[test]
    fn a_policy_filter_by_field_id_validates() {
        validate_policy_filter(&json!({
            "type": "eq",
            "left": { "type": "reference", "id": 1 },
            "right": { "type": "literal", "value": "EU" }
        }))
        .expect("a field id is bindable, so a policy filter may use one");
    }

    /// Partition values and bounds come from manifests an engine wrote, and a
    /// release build aborts on a panic: an absurd date is an error, never the
    /// end of the process.
    #[test]
    fn a_value_outside_the_calendar_is_an_error_and_not_a_panic() {
        let date = Type::Primitive(PrimitiveType::Date);
        let time = Type::Primitive(PrimitiveType::Time);
        let timestamp = Type::Primitive(PrimitiveType::Timestamp);
        let zoned = Type::Primitive(PrimitiveType::Timestamptz);
        for (literal, ty) in [
            (Literal::int(i32::MAX), &date),
            (Literal::int(i32::MIN), &date),
            (Literal::long(i64::MAX), &time),
            (Literal::long(-1), &time),
            (Literal::long(i64::MAX), &timestamp),
            (Literal::long(i64::MIN), &zoned),
        ] {
            assert!(
                single_value_json(literal.clone(), ty).is_err(),
                "{literal:?} as {ty}"
            );
        }

        let day = single_value_json(Literal::int(-1), &date).unwrap();
        assert_eq!(day, json!("1969-12-31"));
        let fraction = single_value_json(Literal::long(-500_000), &zoned).unwrap();
        assert_eq!(fraction, json!("1969-12-31T23:59:59.500+00:00"));
    }

    /// Bounds written before a column was promoted keep their old type.
    #[test]
    fn a_value_written_before_a_promotion_is_encoded() {
        let long = Type::Primitive(PrimitiveType::Long);
        let double = Type::Primitive(PrimitiveType::Double);
        assert_eq!(single_value_json(Literal::int(7), &long).unwrap(), json!(7));
        assert_eq!(
            single_value_json(Literal::float(1.5_f32), &double).unwrap(),
            json!(1.5)
        );
    }

    /// A client writes this string, so a multi-byte character or a sign must be
    /// a `400` and never a slice through the middle of one.
    #[test]
    fn a_binary_literal_that_is_not_hex_is_refused() {
        let schema: SchemaRef = Arc::new(
            Schema::builder()
                .with_fields(vec![
                    NestedField::optional(1, "b", Type::Primitive(PrimitiveType::Binary)).into(),
                ])
                .build()
                .expect("schema builds"),
        );
        let parse = |value: &str| {
            parse_predicate(
                &json!({ "type": "eq", "term": "b", "value": value }),
                &schema,
                CaseSensitivity::Sensitive,
            )
        };

        for bad in ["a\u{e9}b", "\u{e9}", "+f", "-1", " f", "0x", "abc"] {
            assert!(parse(bad).is_err(), "{bad:?} is not hex");
        }
        assert!(parse("00fFA9").is_ok());
        assert!(parse("").is_ok());
    }
}

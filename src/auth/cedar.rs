//! Cedar-based authorization.
//!
//! Cedar is a policy engine rather than a permission table: a decision is the
//! result of evaluating policies against a *principal*, an *action* and a
//! *resource*, with the resource's place in a hierarchy available to the policy.
//! That hierarchy is what lets one policy cover a whole subtree, which is the
//! entire reason to use a policy engine here instead of a role/permission map.
//!
//! # The hierarchy is the point
//!
//! ```text
//! Table::"acme␟analytics␟web␟events"
//!   in Namespace::"acme␟analytics␟web"
//!   in Namespace::"acme␟analytics"
//!   in Tenant::"acme"
//! ```
//!
//! Ancestors are derived by **truncating the identifier**, so establishing them
//! costs no I/O — the path already says where a resource sits. A policy can then
//! say "readable anywhere under `acme␟analytics`" and have it apply to tables
//! that do not exist yet.
//!
//! Getting this wrong is silent: declaring the hierarchy in the schema but
//! building entities with empty parent sets makes `in` never match, so every
//! path-scoped policy fails shut while appearing configured. The tests in this
//! module exist to catch that.
//!
//! # Identifier encoding
//!
//! Path segments are joined with `␟` (unit separator, `\u{1F}`), never `.`. A
//! dotted id would be ambiguous — `Namespace::"a.b"` could denote the namespace
//! `["a", "b"]` or the single namespace named `"a.b"`, both legal — and in an
//! authorization layer ambiguity is a vulnerability: a policy written for one
//! resource would silently match another. Name validation rejects `␟`, so the
//! encoding is injective and truncation is exact.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::LazyLock;

use async_trait::async_trait;
use cedar_policy::{
    Authorizer as CedarEngine, Context, Decision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicyId, PolicySet, Request, RestrictedExpression, Schema, ValidationMode,
    ValidationWarning, Validator,
};

use super::authz::{
    Action, Authorizer, AuthzContext, AuthzDecision, AuthzOutcome, Mask, Obligations, ResourceType,
};
use super::error::{AuthError, Result};
use super::principal::PrincipalType;
use crate::labels::LabelSelector;

/// Separator joining path segments inside an entity id.
///
/// The same character the registries key on and the request path arrives with,
/// and it has to be: an entity id a policy names is built from the same parts a
/// request builds one from, so two spellings of this would make a policy cover a
/// resource nobody can reach and miss the one it was written for.
use crate::names::PART_SEPARATOR as SEP;

/// Cedar schema for the catalog's entities and actions.
///
/// `Tenant` is the root of the resource tree. Under the federated design it
/// becomes the mount; the shape of the hierarchy does not change.
///
/// # Context attributes
///
/// `source_ip` is **optional** in the schema (`source_ip?`) because there is not
/// always an address to report: a library embedding calls the authorizer
/// in-process, with no connection behind the request. Declaring it optional is
/// what makes a policy conditioned on the address fail *closed* in that case —
/// `context has source_ip` is false, so a `when` guarding on it is unsatisfied
/// and an `unless` guarding on it does not exempt the request. Declaring it
/// required instead would make Cedar reject the whole request as ill-formed,
/// which the authorizer reports as a denial too, but with an error that looks
/// like a bug rather than a policy outcome.
const SCHEMA: &str = r#"
namespace Rustberg {
  entity Group;
  // A token's subject, and an API key by its configured name: two kinds, so a
  // token can never be the key that shares its name.
  entity User in [Group] { tenant: String };
  entity ApiKey in [Group] { tenant: String };

  entity Tenant { tenant: String };
  entity Namespace in [Namespace, Tenant] { tenant: String };
  // A table's object labels are its tags: `resource.hasTag("k")`.
  entity Table in [Namespace] { tenant: String } tags String;
  entity View in [Namespace] { tenant: String };

  // The one policy set, under the operator's tenant: read with Read, changed
  // with Manage. Policy is a protected resource like any other, or the model is
  // circular.
  entity PolicySet in [Tenant] { tenant: String };

  action Read, List, Create, Update, Delete, Manage
    appliesTo {
      principal: [User, ApiKey],
      resource: [Tenant, Namespace, Table, View, PolicySet],
      context: { utc_hour: Long, source_ip?: ipaddr, purpose?: String, grant?: String }
    };
}
"#;

/// Default policies reproducing the built-in roles.
///
/// The same grants a role-and-permission table would hardcode, with one
/// difference that matters: because they are policies, a deployment can narrow
/// them to a namespace subtree, add conditions, or replace them outright without
/// changing the server.
///
/// Every rule is conditioned on the resource belonging to the caller's own
/// tenant, so tenant isolation is part of the policy rather than a separate
/// layer that has to be remembered.
pub const DEFAULT_POLICIES: &str = r#"
// Administrators: everything, within their own tenant.
permit(principal in Rustberg::Group::"admin", action, resource)
  when { resource.tenant == principal.tenant };

// Readers: read and list only.
permit(
  principal in Rustberg::Group::"reader",
  action in [Rustberg::Action::"Read", Rustberg::Action::"List"],
  resource
) when { resource.tenant == principal.tenant };

// Writers: read, list, create and update. Deleting is deliberately not granted.
permit(
  principal in Rustberg::Group::"writer",
  action in [
    Rustberg::Action::"Read",
    Rustberg::Action::"List",
    Rustberg::Action::"Create",
    Rustberg::Action::"Update"
  ],
  resource
) when { resource.tenant == principal.tenant };

// Grants: whoever holds an approved grant reads the table, for the grant's
// purpose, until it lapses. Approving needs Manage, which admins hold.
permit(
  principal,
  action == Rustberg::Action::"Read",
  resource is Rustberg::Table
) when { context has grant && resource.tenant == principal.tenant };
"#;

/// Annotation naming a row filter a permit implies.
pub const ROW_FILTER_ANNOTATION: &str = "row_filter";

/// Annotation naming a column a permit withholds.
pub const COLUMN_MASK_ANNOTATION: &str = "column_mask";

/// Annotation selecting the fields a permit withholds by label: `key` or
/// `key=value`, comma-separated. One restriction with [`COLUMN_MASK_ANNOTATION`]:
/// a permit carrying either is a masking permit.
pub const MASK_LABEL_ANNOTATION: &str = "mask_label";

/// Annotations that say something to a person and nothing to the server.
const DESCRIPTIVE_ANNOTATIONS: [&str; 4] = ["id", "description", "doc", "advice"];

/// What one permit's annotations restrict, read when the policy set is loaded.
#[derive(Debug, Default)]
struct Restriction {
    /// The rows it grants; `None` is every row.
    rows: Option<serde_json::Value>,
    /// The fields it withholds; an empty mask is none.
    mask: Mask,
}

/// How deep a policy's expressions may nest. Generous for anything a person
/// writes, and far below the depth at which Cedar's recursive parser,
/// validator and evaluator would exhaust the stack — the management API takes
/// policy text from a caller, so the bound is what keeps it data.
pub const MAX_POLICY_DEPTH: usize = 64;

/// Principals a policy set names in its scopes. See
/// [`CedarAuthorizer::named_principals`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamedPrincipals {
    /// Token subjects named with `principal == Rustberg::User::"…"`.
    pub users: std::collections::BTreeSet<String>,
    /// API keys named with `principal == Rustberg::ApiKey::"…"`.
    pub api_keys: std::collections::BTreeSet<String>,
    /// Groups named with `principal in Rustberg::Group::"…"`.
    pub groups: std::collections::BTreeSet<String>,
}

/// Authorizer backed by a Cedar policy set.
pub struct CedarAuthorizer {
    engine: CedarEngine,
    policies: PolicySet,
    /// The permits that carry a restriction.
    restrictions: HashMap<PolicyId, Restriction>,
    schema: Schema,
    /// Content-derived identifier for this policy set, recorded with every
    /// audited decision. Computed once; read on every request.
    policy_set_version: String,
    /// Whether any policy reads a table's tags. See [`Authorizer::reads_tags`].
    reads_tags: bool,
}

impl std::fmt::Debug for CedarAuthorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CedarAuthorizer")
            .field("policies", &self.policies.policies().count())
            .finish_non_exhaustive()
    }
}

impl CedarAuthorizer {
    /// Builds an authorizer from Cedar policy source.
    ///
    /// Policies are validated against the schema here, so a misspelled entity
    /// type or action is a startup failure. Without validation such a policy
    /// simply never matches, which for a `permit` means access quietly
    /// disappears and for a `forbid` means a restriction quietly does not apply.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Configuration`] if the policies do not parse or do
    /// not validate.
    pub fn new(policy_src: &str) -> Result<Self> {
        let schema = Schema::from_cedarschema_str(SCHEMA)
            .map_err(|e| AuthError::Configuration(format!("Invalid Cedar schema: {e}")))?
            .0;

        let policies = PolicySet::from_str_with_depth_limit(policy_src, MAX_POLICY_DEPTH)
            .map_err(|e| AuthError::Configuration(format!("Invalid Cedar policy: {e}")))?;

        let result = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
        // Cedar reports a policy that can never apply as a warning. It is refused
        // like an error: a permit that silently grants nothing is a nuisance, and
        // a forbid that silently forbids nothing is a hole.
        let errors: Vec<String> = result
            .validation_errors()
            .map(|e| e.to_string())
            .chain(result.validation_warnings().filter_map(|w| match w {
                ValidationWarning::InvalidActionApplication(_)
                | ValidationWarning::ImpossiblePolicy(_) => Some(w.to_string()),
                _ => None,
            }))
            .collect();
        if !errors.is_empty() {
            return Err(AuthError::Configuration(format!(
                "Cedar policy validation failed: {}",
                errors.join("; ")
            )));
        }

        if let Some(template) = policies.templates().next() {
            return Err(AuthError::Configuration(format!(
                "policy '{}' is a template: it has a slot ('?principal' or '?resource') that \
                 nothing here fills, so it would never apply. Name the principal or resource.",
                template.id()
            )));
        }

        let restrictions = Self::read_restrictions(&policies)?;

        let authorizer = Self {
            engine: CedarEngine::new(),
            policies,
            restrictions,
            schema,
            policy_set_version: Self::compute_policy_set_version(policy_src),
            // The two operators that read a tag are identifiers, which Cedar
            // cannot spell any other way. A mention in a comment costs a read.
            reads_tags: policy_src.contains("hasTag") || policy_src.contains("getTag"),
        };
        authorizer.warn_broad_permits();
        Ok(authorizer)
    }

    /// Reads what each permit's annotations restrict.
    ///
    /// Everything that would leave a restriction silently unapplied is refused
    /// instead, as an untypecheckable `forbid` is: a filter or mask that cannot
    /// be read, one that names nothing, one on a `forbid`, and an annotation
    /// this server does not know, which is what a misspelled one looks like.
    ///
    /// Shape only. Whether a column exists is a question about a table, and one
    /// policy covers tables that do not exist yet.
    ///
    /// # Errors
    ///
    /// [`AuthError::Configuration`] naming the policy and what it got wrong.
    fn read_restrictions(policies: &PolicySet) -> Result<HashMap<PolicyId, Restriction>> {
        let mut restrictions = HashMap::new();
        for policy in policies.policies() {
            let refuse =
                |what: String| AuthError::Configuration(format!("policy '{}' {what}", policy.id()));
            let mut restriction = Restriction::default();
            for (name, value) in policy.annotations() {
                match name {
                    ROW_FILTER_ANNOTATION => {
                        let filter = serde_json::from_str(value).map_err(|e| {
                            refuse(format!(
                                "has a @row_filter that is not JSON: {e}. A row filter is an \
                                 Iceberg predicate expression, for example \
                                 {{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}}."
                            ))
                        })?;
                        crate::predicate::validate_policy_filter(&filter).map_err(|e| {
                            refuse(format!("has a @row_filter that is not a predicate: {e}"))
                        })?;
                        restriction.rows = Some(filter);
                    }
                    COLUMN_MASK_ANNOTATION => {
                        restriction.mask.columns = entries(value).map(str::to_string).collect();
                        if restriction.mask.columns.is_empty() {
                            return Err(refuse("has a @column_mask that names no column.".into()));
                        }
                    }
                    MASK_LABEL_ANNOTATION => {
                        for entry in entries(value) {
                            let selector = LabelSelector::parse(entry).ok_or_else(|| {
                                refuse(format!(
                                    "has a @mask_label with '{entry}', which names no label. \
                                     Write 'key' or 'key=value'."
                                ))
                            })?;
                            restriction.mask.labels.insert(selector);
                        }
                        if restriction.mask.labels.is_empty() {
                            return Err(refuse("has a @mask_label that names no label.".into()));
                        }
                    }
                    name if DESCRIPTIVE_ANNOTATIONS.contains(&name) => {}
                    name => {
                        return Err(refuse(format!(
                            "has an unknown annotation @{name}. The ones that restrict are \
                             @{ROW_FILTER_ANNOTATION}, @{COLUMN_MASK_ANNOTATION} and \
                             @{MASK_LABEL_ANNOTATION}; to describe a policy, use @{}.",
                            DESCRIPTIVE_ANNOTATIONS.join(", @")
                        )));
                    }
                }
            }

            if restriction.rows.is_none() && restriction.mask.is_empty() {
                continue;
            }
            if policy.effect() == cedar_policy::Effect::Forbid {
                return Err(refuse(
                    "is a forbid that carries a restriction. A forbid refuses the whole request, \
                     so the restriction would never apply: put it on the permit."
                        .into(),
                ));
            }
            restrictions.insert(policy.id().clone(), restriction);
        }
        Ok(restrictions)
    }

    /// Notes at load time that this policy set can void its own row filters.
    ///
    /// Deliberately crude: it reports that *some* permit carries a filter while
    /// *some other* permit does not, without asking whether the two can ever
    /// match one request. Answering that exactly is decidable for Cedar and
    /// needs an SMT solver this binary does not carry — see
    /// [`Self::warn_voided`].
    ///
    /// So this does not claim a filter *will* be voided. It says the policy set
    /// has the shape in which that happens, names the unannotated permits, and
    /// leaves the exact answer to `warn_voided` on the first request that
    /// actually demonstrates it. That division is the point: the cheap check runs
    /// before any traffic and over-reports, the exact one needs traffic and never
    /// over-reports.
    ///
    /// Silent for the overwhelmingly common case of a policy set with no filters
    /// at all.
    fn warn_broad_permits(&self) {
        for (restriction, unannotated) in self.broad_permits_over_restrictions() {
            tracing::warn!(
                restriction = %restriction,
                unannotated_permits = ?unannotated,
                policy_set_version = %self.policy_set_version,
                "This policy set carries @{restriction} on some permits and not others. \
                 Wherever one of the listed permits matches the same request as an annotated \
                 one, the restriction is voided — permits grant, so an unannotated permit \
                 contributes every row to the union of filters and withholds no column from \
                 the intersection of masks. Check the listed permits against the annotated \
                 ones."
            );
        }
    }

    /// Unannotated permits, **per restriction kind**, when this policy set also
    /// carries that kind somewhere.
    ///
    /// Empty when nothing can be voided: no annotations anywhere, or every
    /// permit annotated with every kind in use. Separated from the warning so it
    /// can be asserted on directly — a test that had to capture log output would
    /// be testing `tracing`.
    ///
    /// # Why the kinds are counted separately
    ///
    /// They compose in opposite directions but are voided identically: row
    /// filters are OR-ed, so an unannotated permit contributes "every row";
    /// column masks are intersected, so an unannotated permit contributes
    /// "withhold nothing". Either way the restriction disappears.
    ///
    /// Asking one question about both kinds together missed the most likely way
    /// an operator hits this. Split the two restrictions across two permits —
    /// one carrying `@row_filter`, the other `@column_mask`, which is how anyone
    /// writing "EU rows, and hide `ssn`" naturally spells it — and *both* permits
    /// look annotated. Each one is nonetheless unannotated for the *other's*
    /// kind, so each voids the other, and the caller sees every row and every
    /// column while the policy file reads as though it restricts both.
    fn broad_permits_over_restrictions(&self) -> Vec<(&'static str, Vec<String>)> {
        [ROW_FILTER_ANNOTATION, COLUMN_MASK_ANNOTATION]
            .into_iter()
            .filter_map(|restriction| {
                let mut annotated = 0usize;
                let mut unannotated: Vec<String> = Vec::new();

                for policy in self.policies.policies() {
                    // Only permits compose this way. A `forbid` restricts
                    // regardless of whether it is annotated, so it can never
                    // void a restriction.
                    if policy.effect() != cedar_policy::Effect::Permit {
                        continue;
                    }
                    let annotated_here = self.restrictions.get(policy.id()).is_some_and(|r| {
                        if restriction == ROW_FILTER_ANNOTATION {
                            r.rows.is_some()
                        } else {
                            !r.mask.is_empty()
                        }
                    });
                    if annotated_here {
                        annotated += 1;
                    } else {
                        unannotated.push(policy.id().to_string());
                    }
                }

                if annotated == 0 || unannotated.is_empty() {
                    return None;
                }
                unannotated.sort();
                Some((restriction, unannotated))
            })
            .collect()
    }

    /// The principals this policy set scopes to by name, read from Cedar's own
    /// policy AST — never by matching text.
    ///
    /// A rule written `principal == Rustberg::ApiKey::"etl"` names an exact
    /// principal; one written `principal in Rustberg::Group::"eu"` (or
    /// `principal is … in …`) names a group; an unconstrained or type-only
    /// scope names nobody, which is what "anyone" stands for. Conditions in a
    /// `when` clause are not scopes and are not read: the list is a starting
    /// set of people to check, not a model of who matches.
    #[must_use]
    pub fn named_principals(&self) -> NamedPrincipals {
        use cedar_policy::PrincipalConstraint as P;
        let mut named = NamedPrincipals::default();
        for policy in self.policies.policies() {
            let uid = match policy.principal_constraint() {
                P::Eq(uid) | P::In(uid) | P::IsIn(_, uid) => uid,
                P::Any | P::Is(_) => continue,
            };
            let id = uid.id().unescaped().to_string();
            match uid.type_name().basename() {
                "Group" => {
                    named.groups.insert(id);
                }
                "User" => {
                    named.users.insert(id);
                }
                "ApiKey" => {
                    named.api_keys.insert(id);
                }
                _ => {}
            }
        }
        named
    }

    /// Whether the policy set contains no policies at all.
    ///
    /// Such a set denies everything, which is a startup failure for a real
    /// deployment: it accepts nobody, including anyone trying to repair it.
    pub fn is_empty(&self) -> bool {
        self.policies.policies().count() == 0
    }

    /// An authorizer with no policies: everything is denied.
    ///
    /// Useful as an explicit "nothing is permitted yet" starting point.
    pub fn empty() -> Result<Self> {
        Self::new("")
    }

    /// An authorizer carrying [`DEFAULT_POLICIES`].
    pub fn with_default_policies() -> Result<Self> {
        Self::new(DEFAULT_POLICIES)
    }

    fn uid(entity_type: &'static str, id: &str) -> EntityUid {
        // Parsing a type name costs more than building the entity it names, and
        // there are nine of them.
        static TYPES: LazyLock<HashMap<&str, EntityTypeName>> = LazyLock::new(|| {
            [
                "Tenant",
                "Namespace",
                "Table",
                "View",
                "PolicySet",
                "Group",
                "User",
                "ApiKey",
                "Action",
            ]
            .into_iter()
            .map(|name| {
                let full = EntityTypeName::from_str(&format!("Rustberg::{name}"));
                (name, full.expect("a type of the schema"))
            })
            .collect()
        });
        EntityUid::from_type_name_and_id(TYPES[entity_type].clone(), EntityId::new(id))
    }

    /// Builds the resource entity and every ancestor it has.
    ///
    /// Returns the resource's own uid alongside the entities, since the caller
    /// needs it for the request.
    fn resource_entities(ctx: &AuthzContext) -> Result<(EntityUid, Vec<Entity>)> {
        let tenant = &ctx.resource.tenant_id;
        let mut entities = Vec::new();

        let attrs = || {
            HashMap::from([(
                "tenant".to_string(),
                RestrictedExpression::new_string(tenant.clone()),
            )])
        };
        let build = |uid: EntityUid, parents: HashSet<EntityUid>| -> Result<Entity> {
            Entity::new(uid, attrs(), parents)
                .map_err(|e| AuthError::Internal(format!("Invalid resource entity: {e}")))
        };

        // Root.
        let tenant_uid = Self::uid("Tenant", tenant);
        entities.push(build(tenant_uid.clone(), HashSet::new())?);

        // The policy set hangs directly off the tenant and has no namespace
        // path, so it is resolved before the namespace chain is walked.
        if ctx.resource.resource_type == ResourceType::PolicySet {
            let uid = Self::uid("PolicySet", tenant);
            entities.push(build(uid.clone(), HashSet::from([tenant_uid]))?);
            return Ok((uid, entities));
        }

        // Each namespace level is a child of the level above it, and the first
        // is a child of the tenant. Building the chain here is what makes
        // `resource in Namespace::"..."` work for descendants.
        let namespace = ctx.resource.namespace.clone().unwrap_or_default();
        let mut parent = tenant_uid.clone();
        let mut path = tenant.clone();

        for level in &namespace {
            path.push(SEP);
            path.push_str(level);
            let uid = Self::uid("Namespace", &path);
            entities.push(build(uid.clone(), HashSet::from([parent.clone()]))?);
            parent = uid;
        }

        // A named leaf is a table or a view; without a name the resource *is*
        // the namespace (or the tenant, when there is no namespace either).
        let resource_uid = match (&ctx.resource.name, &ctx.resource.resource_type) {
            (Some(name), kind) => {
                let leaf_type = match kind {
                    ResourceType::View => "View",
                    _ => "Table",
                };
                path.push(SEP);
                path.push_str(name);
                let uid = Self::uid(leaf_type, &path);
                let entity = if leaf_type == "Table" {
                    Entity::new_with_tags(
                        uid.clone(),
                        attrs(),
                        [parent.clone()],
                        ctx.resource
                            .tags
                            .iter()
                            .map(|(k, v)| (k.clone(), RestrictedExpression::new_string(v.clone()))),
                    )
                    .map_err(|e| AuthError::Internal(format!("Invalid resource entity: {e}")))?
                } else {
                    build(uid.clone(), HashSet::from([parent.clone()]))?
                };
                entities.push(entity);
                uid
            }
            (None, _) => parent,
        };

        Ok((resource_uid, entities))
    }

    /// Builds the principal entity and the groups it belongs to.
    fn principal_entities(ctx: &AuthzContext) -> Result<(EntityUid, Vec<Entity>)> {
        let kind = match ctx.principal.principal_type() {
            PrincipalType::ApiKey => "ApiKey",
            _ => "User",
        };
        let uid = Self::uid(kind, ctx.principal.id());

        let mut entities = Vec::new();
        let mut groups = HashSet::new();

        // Roles are the principal's groups. They come from the token or the API
        // key, so no lookup is needed here either.
        for role in ctx.principal.roles() {
            let group = Self::uid("Group", role);
            entities.push(Entity::new_no_attrs(group.clone(), HashSet::new()));
            groups.insert(group);
        }

        let attrs = HashMap::from([(
            "tenant".to_string(),
            RestrictedExpression::new_string(ctx.principal.tenant_id().to_string()),
        )]);

        entities.push(
            Entity::new(uid.clone(), attrs, groups)
                .map_err(|e| AuthError::Internal(format!("Invalid principal entity: {e}")))?,
        );

        Ok((uid, entities))
    }

    /// Evaluates `ctx`, returning the decision, the obligations the matching
    /// policies carry, and the ids of those policies.
    pub fn evaluate(&self, ctx: &AuthzContext) -> Result<AuthzOutcome> {
        let (principal_uid, principal_entities) = Self::principal_entities(ctx)?;
        let (resource_uid, resource_entities) = Self::resource_entities(ctx)?;

        let entities = Entities::from_entities(
            principal_entities.into_iter().chain(resource_entities),
            Some(&self.schema),
        )
        .map_err(|e| AuthError::Internal(format!("Failed to build Cedar entities: {e}")))?;

        // Time is supplied as UTC. A policy meaning "outside business hours"
        // must not change meaning when a replica moves region.
        let mut pairs = vec![(
            "utc_hour".to_string(),
            RestrictedExpression::new_long(i64::from(current_utc_hour())),
        )];

        // Omitted entirely when there is no address, rather than substituted with
        // a placeholder. A sentinel like 0.0.0.0 would silently satisfy or
        // violate `isInRange` checks; an absent optional attribute makes every
        // condition that reads it unsatisfied, which fails closed.
        if let Some(ip) = ctx.request.source_ip {
            pairs.push((
                "source_ip".to_string(),
                RestrictedExpression::new_ip(ip.to_string()),
            ));
        }

        // Absent, never empty, when the credential states no purpose: a policy
        // testing `context.purpose` then reads `context has purpose` first.
        if let Some(purpose) = &ctx.request.purpose {
            pairs.push((
                "purpose".to_string(),
                RestrictedExpression::new_string(purpose.clone()),
            ));
        }

        // A grant opens a table for reading and nothing else: offered only on
        // `Read`, so even `permit(principal, action, resource) when
        // { context has grant }` cannot turn it into a write.
        if ctx.action == Action::Read
            && let Some(grant) = &ctx.request.grant
        {
            pairs.push((
                "grant".to_string(),
                RestrictedExpression::new_string(grant.clone()),
            ));
        }

        let context = Context::from_pairs(pairs)
            .map_err(|e| AuthError::Internal(format!("Failed to build Cedar context: {e}")))?;

        let request = Request::new(
            principal_uid,
            Self::uid("Action", ctx.action.cedar_name()),
            resource_uid,
            context,
            // Passing the schema makes Cedar reject a request that does not fit
            // it, rather than evaluating something the policies cannot describe.
            Some(&self.schema),
        )
        .map_err(|e| AuthError::Internal(format!("Invalid Cedar request: {e}")))?;

        let response = self
            .engine
            .is_authorized(&request, &self.policies, &entities);

        // Named on both branches. On a permit these are the permits that
        // matched; on a denial they are the *forbids* that matched, and an empty
        // list means nothing forbade the request and nothing permitted it
        // either. Both are worth being able to tell apart afterwards.
        // Sorted, because Cedar reports them in no order and two evaluations of one
        // request have to come out equal.
        let mut matched: Vec<&PolicyId> = response.diagnostics().reason().collect();
        matched.sort_unstable();
        let matched_policies: Vec<String> = matched.iter().map(|id| id.to_string()).collect();

        // A policy that fails to *evaluate* is a policy Cedar skipped.
        //
        // This is the one place where "deny by default, including on evaluation
        // error" has to be implemented rather than inherited. Cedar's contract
        // is that an erroring policy contributes nothing and is reported here,
        // not that the request is denied — so a `forbid` whose condition raises
        // is silently not applied, and a request the operator wrote a rule to
        // stop is decided by whatever `permit` still stands.
        //
        // Load-time validation does not close it. The validator types
        // expressions and refuses some of the constructors that could raise, but
        // `Long` arithmetic typechecks and overflows at run time.
        //
        // Loud rather than sampled: such a policy is not doing its job on every
        // request that reaches it.
        let errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(|error| error.to_string())
            .collect();
        if !errors.is_empty() {
            tracing::error!(
                errors = ?errors,
                resource = %ctx.resource.path(),
                action = %ctx.action,
                policy_set_version = %self.policy_set_version,
                "A policy failed to evaluate. Cedar skips such a policy, so a forbid that \
                 errors would not have been applied; denying instead."
            );
            return Ok(AuthzOutcome {
                decision: AuthzDecision::Deny(format!(
                    "A policy failed to evaluate for '{}' on '{}', so this request is denied \
                     rather than decided by the rules that did evaluate.",
                    ctx.action,
                    ctx.resource.path()
                )),
                obligations: Obligations::default(),
                matched_policies,
            });
        }

        match response.decision() {
            Decision::Allow => {
                let obligations = self.collect_obligations(&matched, ctx);
                // The rules have no rows to filter and name what a restriction
                // hides, so an answer could not carry one. Decided here, so the
                // review of a change says the same as the endpoint.
                if ctx.resource.resource_type == ResourceType::PolicySet && !obligations.is_empty()
                {
                    return Ok(AuthzOutcome {
                        decision: AuthzDecision::Deny(
                            "The permits that match carry a row filter or column mask, and the \
                             policy set cannot be shown with either applied."
                                .to_string(),
                        ),
                        obligations: Obligations::default(),
                        matched_policies,
                    });
                }
                Ok(AuthzOutcome {
                    decision: AuthzDecision::Allow,
                    obligations,
                    matched_policies,
                })
            }
            Decision::Deny => {
                // The message distinguishes the two shapes of denial, because
                // they send an operator to different places: a forbid that
                // matched is a rule to read, and nothing matching is a missing
                // permit.
                let reason = if matched_policies.is_empty() {
                    format!(
                        "No policy permits '{}' on '{}'",
                        ctx.action,
                        ctx.resource.path()
                    )
                } else {
                    format!(
                        "Forbidden by policy on '{}' for '{}'",
                        ctx.resource.path(),
                        ctx.action
                    )
                };

                Ok(AuthzOutcome {
                    decision: AuthzDecision::Deny(reason),
                    obligations: Obligations::default(),
                    matched_policies,
                })
            }
        }
    }

    /// A stable identifier for this policy set, derived from its content.
    ///
    /// # Why content rather than a counter
    ///
    /// A version number needs somewhere authoritative to live and something to
    /// increment it — which is the policy administration API that does not exist
    /// yet. A content hash needs neither, is identical on every replica that
    /// loaded the same policies, and answers the question the audit trail
    /// actually asks: *were these two decisions evaluated against the same
    /// rules?* Two replicas serving different policy files are immediately
    /// visible as two versions in the stream.
    ///
    /// It is computed once at construction, because it is read on every audited
    /// decision.
    ///
    /// Delegated to [`policy_store::version_of`] rather than reimplemented, so
    /// the version stamped on an audit record and the version recorded against
    /// a stored revision are the same string *by construction*. Two copies of
    /// this that drifted would make a record's `policy_set_version` name a
    /// revision that does not exist.
    ///
    /// [`policy_store::version_of`]: super::policy_store::version_of
    fn compute_policy_set_version(policy_src: &str) -> String {
        super::policy_store::version_of(policy_src)
    }

    /// Reports a row filter that a broad, unannotated permit has just voided.
    ///
    /// # Why this is a runtime warning and not a startup check
    ///
    /// The hazard is real and is the most likely way a deployment accidentally
    /// grants everything: a `permit(principal in Group::"staff", …)` with no
    /// `@row_filter` voids every row filter for anyone who is also in `staff`.
    /// The composition is correct — permits grant, and unrestricted OR anything
    /// is unrestricted — which is exactly what makes it dangerous. Nothing looks
    /// wrong in the policy file.
    ///
    /// The obvious answer is to detect it at load time by finding unannotated
    /// permits that *overlap* annotated ones. That requires deciding whether two
    /// Cedar policies can ever match the same request — which, for Cedar
    /// specifically, is **decidable**: the language was designed to be analyzable
    /// and `cedar-policy-symcc` answers exactly this question by compiling both
    /// policies to SMT, with a counterexample request when they do overlap.
    ///
    /// It is not done here because that solver is an external binary, and a
    /// useful deployment of this server is one file and no dependencies. The
    /// analysis belongs in tooling an operator runs over a policy set before
    /// installing it, not in the request path of a catalog.
    ///
    /// Here there is nothing to approximate. Cedar has already told us which
    /// policies matched **this** request. If one carried a filter and another did
    /// not, the filter was voided — as a fact, for a request that really
    /// happened, naming the permit responsible. No false positives are possible.
    ///
    /// The cost is that it needs a request to fire, so it cannot fail a startup.
    /// [`Self::warn_broad_permits`] covers that half at load time, conservatively,
    /// which is the right place for the approximate check precisely because it is
    /// approximate.
    ///
    /// Reported once per resource per policy set, like the alignment warning:
    /// editing the policies reports again, since the operator has changed the
    /// thing the warning is about.
    fn warn_voided(&self, resource: &str, what: &str, unrestricted_permits: &[String]) {
        let key = format!("{}{SEP}{what}{SEP}{resource}", self.policy_set_version);
        if voided_reported().get(&key).is_some() {
            return;
        }
        voided_reported().insert(key, ());

        tracing::warn!(
            resource = %resource,
            restriction = %what,
            permits = ?unrestricted_permits,
            policy_set_version = %self.policy_set_version,
            "A policy restriction was voided: these permits also matched this request and \
             carry no {what}, so the caller is unrestricted. Permits grant — an unannotated \
             permit contributes every row to the union of filters, and withholds no column \
             from the intersection of masks. Narrow the listed permits or annotate them."
        );
    }

    /// Gathers row filters and column masks from the policies that matched.
    fn collect_obligations(&self, matched: &[&PolicyId], ctx: &AuthzContext) -> Obligations {
        if matched.iter().all(|id| !self.restrictions.contains_key(id)) {
            return Obligations::default();
        }

        let mut row_filters = Vec::new();
        let mut masks: Vec<Mask> = Vec::new();
        let mut unfiltered: Vec<String> = Vec::new();
        let mut unmasked: Vec<String> = Vec::new();
        for id in matched {
            let restriction = self.restrictions.get(id);
            match restriction.and_then(|r| r.rows.clone()) {
                Some(filter) => row_filters.push(filter),
                None => unfiltered.push(id.to_string()),
            }
            let mask = restriction.map(|r| r.mask.clone()).unwrap_or_default();
            if mask.is_empty() {
                unmasked.push(id.to_string());
            }
            masks.push(mask);
        }

        // Each condition below is the *fact* that a restriction was voided, not
        // a guess at one: these permits matched this request, at least one
        // carried the annotation, and at least one did not. A permit without a
        // filter grants every row, and one without a mask grants every column.
        if !unfiltered.is_empty() && !row_filters.is_empty() {
            self.warn_voided(&ctx.resource.path(), "@row_filter", &unfiltered);
            row_filters.clear();
        }
        if !unmasked.is_empty() && unmasked.len() < masks.len() {
            self.warn_voided(&ctx.resource.path(), "@column_mask", &unmasked);
        }

        // Intersection: a field is withheld only if every matching permit
        // withholds it.
        let column_masks = Obligations::intersect_masks(masks);

        Obligations {
            row_filters,
            column_masks,
        }
    }
}

/// The entries of a comma-separated annotation. A trailing comma adds none.
fn entries(list: &str) -> impl Iterator<Item = &str> {
    list.split(',').map(str::trim).filter(|e| !e.is_empty())
}

/// Resources already reported as having had a filter voided.
///
/// Keyed by policy-set version and resource, so a policy edit reports again.
/// Bounded and self-expiring for the same reason the alignment cache is: an
/// unbounded set keyed by resource is a memory leak proportional to catalog size.
fn voided_reported() -> &'static moka::sync::Cache<String, ()> {
    use std::sync::OnceLock;
    use std::time::Duration;
    static REPORTED: OnceLock<moka::sync::Cache<String, ()>> = OnceLock::new();
    REPORTED.get_or_init(|| {
        moka::sync::Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(3600))
            .build()
    })
}

/// Current hour in UTC, 0–23.
fn current_utc_hour() -> u32 {
    use chrono::Timelike;
    chrono::Utc::now().hour()
}

#[async_trait]
impl Authorizer for CedarAuthorizer {
    async fn decide(&self, ctx: &AuthzContext) -> AuthzOutcome {
        match self.evaluate(ctx) {
            Ok(outcome) => outcome,
            // Deny by default, including on evaluation error: a policy engine
            // that fails open is worse than none, because it is trusted.
            Err(e) => {
                tracing::error!(error = %e, "Cedar evaluation failed; denying");
                AuthzOutcome::deny("Authorization evaluation failed")
            }
        }
    }

    fn policy_set_version(&self) -> Option<String> {
        Some(self.policy_set_version.clone())
    }

    fn reads_tags(&self) -> bool {
        self.reads_tags
    }
}

#[cfg(test)]
mod tests {

    /// A policy nested deeper than any rule a person writes is refused, not
    /// parsed: Cedar recurses once per level, and the management API accepts
    /// policy text from a caller, so unbounded nesting is a way to abort the
    /// process.
    #[test]
    fn a_policy_nested_beyond_the_limit_is_refused() {
        let depth = MAX_POLICY_DEPTH * 4;
        let condition = format!("{}true{}", "(".repeat(depth), ")".repeat(depth));
        let source = format!("permit(principal, action, resource) when {{ {condition} }};");
        let error = CedarAuthorizer::new(&source).expect_err("refused");
        assert!(
            error.to_string().contains("Invalid Cedar policy"),
            "{error}"
        );

        let shallow = format!(
            "permit(principal, action, resource) when {{ {}true{} }};",
            "(".repeat(8),
            ")".repeat(8)
        );
        assert!(
            CedarAuthorizer::new(&shallow).is_ok(),
            "ordinary nesting loads"
        );
    }

    /// Labels cost a catalog read per listed table, so a policy set that never
    /// looks at one must say so — and one that does must never be missed.
    #[test]
    fn a_policy_set_knows_whether_it_reads_tags() {
        let reads = |source: &str| CedarAuthorizer::new(source).unwrap().reads_tags();
        assert!(!reads(DEFAULT_POLICIES));
        assert!(reads(
            r#"forbid(principal, action, resource is Rustberg::Table)
                 when { resource . hasTag ("tier") };"#
        ));
        assert!(reads(
            r#"forbid(principal, action, resource is Rustberg::Table)
                 unless { resource.hasTag("a") && resource.getTag("a") == "b" };"#
        ));
    }

    #[test]
    fn named_principals_are_read_from_the_scopes() {
        let authorizer = CedarAuthorizer::new(
            r#"
            permit(principal == Rustberg::ApiKey::"etl", action, resource);
            permit(principal == Rustberg::User::"bob", action, resource);
            permit(principal in Rustberg::Group::"eu", action, resource);
            permit(principal is Rustberg::User in Rustberg::Group::"ops", action, resource);
            permit(principal, action, resource) when { principal in Rustberg::Group::"hidden" };
            "#,
        )
        .expect("valid");
        let named = authorizer.named_principals();
        assert_eq!(named.api_keys, ["etl".to_string()].into());
        assert_eq!(named.users, ["bob".to_string()].into());
        assert_eq!(
            named.groups,
            ["eu".to_string(), "ops".to_string()].into(),
            "a group only in a condition is not a scope"
        );
    }
    use super::*;
    use crate::auth::Principal;
    use crate::auth::authz::{RequestContext, Resource};
    use crate::auth::principal::{AuthMethod, PrincipalBuilder, PrincipalType};

    fn principal(roles: &[&str], tenant: &str) -> Principal {
        let mut b = PrincipalBuilder::new(
            "alice",
            "Alice",
            PrincipalType::User,
            tenant,
            AuthMethod::ApiKey,
        );
        for r in roles {
            b = b.with_role(*r);
        }
        b.build()
    }

    /// A rule whose action can never apply to its principal or resource never matches, so loading it would
    /// leave a permit that silently grants nothing. It is refused, naming the policy — whatever severity the
    /// Cedar validator gives that finding.
    #[test]
    fn a_policy_whose_action_cannot_apply_is_refused() {
        let Err(err) = CedarAuthorizer::new(
            r#"permit(principal is Rustberg::Group, action == Rustberg::Action::"Read", resource);"#,
        ) else {
            panic!("a policy that can never apply must not load");
        };
        let message = err.to_string();
        assert!(message.contains("policy0"), "{message}");
    }

    /// A key and a token subject of one name are two principals: a rule naming the key admits no token, so an
    /// identity provider can never issue a token that inherits a key's grants — and the other way round.
    #[test]
    fn a_rule_naming_a_key_does_not_admit_a_user_of_that_name() {
        let authz = CedarAuthorizer::new(
            r#"permit(principal == Rustberg::ApiKey::"svc-etl", action == Rustberg::Action::"Read", resource);"#,
        )
        .unwrap();
        let as_kind = |kind| {
            let who = PrincipalBuilder::new("svc-etl", "svc-etl", kind, "acme", AuthMethod::ApiKey)
                .build();
            let ctx = AuthzContext::new(who, Resource::table("acme", ["ns"], "t"), Action::Read);
            authz.evaluate(&ctx).unwrap().decision.is_allowed()
        };
        assert!(
            as_kind(PrincipalType::ApiKey),
            "the key the rule names is refused"
        );
        assert!(
            !as_kind(PrincipalType::User),
            "a token subject inherited a key's grant"
        );
    }

    fn table_ctx(tenant: &str, ns: &[&str], name: &str, action: Action) -> AuthzContext {
        AuthzContext::new(
            principal(&["analysts"], tenant),
            Resource::table(tenant, ns.iter().map(|s| s.to_string()), name),
            action,
        )
    }

    // ── The hierarchy ─────────────────────────────────────────────────────

    /// The whole reason for Cedar: a policy on an ancestor must cover a
    /// descendant that the policy never names.
    #[test]
    fn policy_on_ancestor_namespace_covers_nested_table() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Namespace::"acme\u{1F}analytics"
               );"#,
        )
        .unwrap();

        let ctx = table_ctx("acme", &["analytics", "web"], "events", Action::Read);
        assert!(
            authz.evaluate(&ctx).unwrap().decision.is_allowed(),
            "hierarchy is not established: `in` did not match a descendant"
        );
    }

    #[test]
    fn policy_on_tenant_covers_everything_beneath_it() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               );"#,
        )
        .unwrap();

        let ctx = table_ctx("acme", &["a", "b", "c"], "t", Action::Read);
        assert!(authz.evaluate(&ctx).unwrap().decision.is_allowed());
    }

    /// A sibling subtree must not be swept in.
    #[test]
    fn policy_does_not_leak_to_sibling_namespace() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Namespace::"acme\u{1F}analytics"
               );"#,
        )
        .unwrap();

        let ctx = table_ctx("acme", &["finance"], "ledger", Action::Read);
        assert!(authz.evaluate(&ctx).unwrap().decision.is_denied());
    }

    /// Cross-tenant access must be denied even for the same paths, because the
    /// tenant is the root of the hierarchy.
    #[test]
    fn policy_does_not_cross_tenants() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               );"#,
        )
        .unwrap();

        let ctx = table_ctx("other", &["analytics"], "events", Action::Read);
        assert!(authz.evaluate(&ctx).unwrap().decision.is_denied());
    }

    /// Dots are legal in names, so a dotted encoding would make `["a.b"]` and
    /// `["a","b"]` the same entity and let one policy match the other resource.
    #[test]
    fn dotted_name_is_not_confused_with_nesting() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Namespace::"acme\u{1F}a\u{1F}b"
               );"#,
        )
        .unwrap();

        // Permitted: the genuine nested namespace a / b.
        let nested = table_ctx("acme", &["a", "b"], "t", Action::Read);
        assert!(authz.evaluate(&nested).unwrap().decision.is_allowed());

        // Denied: a single namespace whose name happens to be "a.b".
        let dotted = table_ctx("acme", &["a.b"], "t", Action::Read);
        assert!(
            authz.evaluate(&dotted).unwrap().decision.is_denied(),
            "dotted name collided with the nested namespace"
        );
    }

    // ── Default posture ───────────────────────────────────────────────────

    #[test]
    fn empty_policy_set_denies() {
        let authz = CedarAuthorizer::empty().unwrap();
        let ctx = table_ctx("acme", &["ns"], "t", Action::Read);
        assert!(authz.evaluate(&ctx).unwrap().decision.is_denied());
    }

    #[test]
    fn forbid_overrides_permit() {
        let authz = CedarAuthorizer::new(
            r#"
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            forbid(
              principal,
              action == Rustberg::Action::"Read",
              resource in Rustberg::Namespace::"acme\u{1F}secret"
            );"#,
        )
        .unwrap();

        assert!(
            authz
                .evaluate(&table_ctx("acme", &["public"], "t", Action::Read))
                .unwrap()
                .decision
                .is_allowed()
        );
        assert!(
            authz
                .evaluate(&table_ctx("acme", &["secret"], "t", Action::Read))
                .unwrap()
                .decision
                .is_denied()
        );
    }

    #[test]
    fn action_is_discriminated() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               );"#,
        )
        .unwrap();

        assert!(
            authz
                .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
                .unwrap()
                .decision
                .is_allowed()
        );
        assert!(
            authz
                .evaluate(&table_ctx("acme", &["ns"], "t", Action::Delete))
                .unwrap()
                .decision
                .is_denied()
        );
    }

    // ── Validation ────────────────────────────────────────────────────────

    /// A misspelled entity type would simply never match, so a `permit` would
    /// silently grant nothing. It must fail at load instead.
    #[test]
    fn misspelled_policy_is_rejected_at_load() {
        let err = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Namesapce::"acme"
               );"#,
        )
        .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("validation")
                || err.to_string().to_lowercase().contains("invalid")
        );
    }

    #[test]
    fn unparseable_policy_is_rejected_at_load() {
        assert!(CedarAuthorizer::new("this is not cedar").is_err());
    }

    // ── Voided row filters ────────────────────────────────────────────────

    /// The load-time check fires on the *shape* that permits voiding.
    ///
    /// It does not decide whether the two permits can actually meet — that is
    /// the overlap analysis this deliberately does not attempt — so a policy set
    /// mixing annotated and unannotated permits is reported whether or not any
    /// request will ever demonstrate it.
    #[test]
    fn a_policy_set_mixing_filtered_and_unfiltered_permits_has_the_voiding_shape() {
        let mixed = CedarAuthorizer::new(
            r#"
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            permit(
              principal in Rustberg::Group::"staff",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );"#,
        )
        .unwrap();
        assert_eq!(
            mixed.broad_permits_over_restrictions(),
            vec![("row_filter", vec!["policy1".to_string()])],
            "the unannotated permit is the one that voids"
        );

        // The common case — no filters anywhere — must stay silent, or the
        // warning is noise every deployment learns to ignore.
        let unfiltered = CedarAuthorizer::new(DEFAULT_POLICIES).unwrap();
        assert!(
            unfiltered.broad_permits_over_restrictions().is_empty(),
            "a policy set with no filters has nothing to void"
        );

        // Every permit annotated: nothing can void anything.
        let all_filtered = CedarAuthorizer::new(
            r#"
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"US\"}")
            permit(
              principal in Rustberg::Group::"us",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );"#,
        )
        .unwrap();
        assert!(all_filtered.broad_permits_over_restrictions().is_empty());
    }

    /// The shape an operator reaches for first, and the one a single combined
    /// check missed: "EU rows, and hide `ssn`" written as two permits.
    ///
    /// Each permit is annotated — so neither looks broad — yet each is
    /// *unannotated for the other's kind*, and permits grant. The row filter is
    /// voided by the mask permit and the mask by the filter permit, leaving a
    /// caller who sees every row and every column while the policy file reads as
    /// though it restricts both.
    #[test]
    fn two_permits_carrying_different_restrictions_void_each_other() {
        let authz = CedarAuthorizer::new(
            r#"
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            @column_mask("ssn")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );"#,
        )
        .unwrap();

        assert_eq!(
            authz.broad_permits_over_restrictions(),
            vec![
                ("row_filter", vec!["policy1".to_string()]),
                ("column_mask", vec!["policy0".to_string()]),
            ],
            "each permit is unannotated for the other's restriction, and must be named"
        );

        let outcome = authz
            .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
            .unwrap();
        assert!(outcome.decision.is_allowed());
        assert!(
            outcome.obligations.is_empty(),
            "both restrictions really are voided; the warning is not a false alarm"
        );
    }

    /// A policy that reads as a restriction and would restrict nothing does not
    /// load.
    #[test]
    fn a_restriction_that_would_not_apply_is_refused_at_load() {
        let permit = r#"permit(principal, action == Rustberg::Action::"Read", resource);"#;
        let forbid = r#"forbid(principal, action == Rustberg::Action::"Read", resource);"#;
        for (policy, says) in [
            (format!(r#"@colum_mask("ssn") {permit}"#), "@colum_mask"),
            (format!(r#"@row_filters("{{}}") {permit}"#), "@row_filters"),
            (format!(r#"@column_mask("") {permit}"#), "names no column"),
            (
                format!(r#"@column_mask(" , ") {permit}"#),
                "names no column",
            ),
            (format!(r#"@mask_label("") {permit}"#), "names no label"),
            (format!(r#"@mask_label("tier,=pii") {permit}"#), "'=pii'"),
            (format!(r#"@column_mask("ssn") {forbid}"#), "is a forbid"),
            (
                r#"permit(principal == ?principal, action, resource);"#.to_string(),
                "is a template",
            ),
            (
                r#"forbid(principal, action, resource is Rustberg::View)
                   when { resource.hasTag("pii") };"#
                    .to_string(),
                "impossible",
            ),
        ] {
            match CedarAuthorizer::new(&policy) {
                Err(AuthError::Configuration(message)) => {
                    assert!(message.contains(says), "{policy}: {message}");
                }
                other => panic!("{policy}: {other:?}"),
            }
        }

        for described in ["id", "description", "doc", "advice"] {
            CedarAuthorizer::new(&format!(r#"@{described}("why") {permit}"#)).unwrap();
        }
        CedarAuthorizer::new(&format!(r#"@column_mask("ssn,") {permit}"#)).unwrap();
    }

    /// Cedar reports matched policies in no order. Two evaluations of one request
    /// have to agree all the same: a policy review compares them.
    #[test]
    fn one_request_always_gets_the_same_outcome() {
        let policies: String = (0..6)
            .map(|i| {
                format!(
                    r#"@row_filter("{{\"type\":\"eq\",\"term\":\"n\",\"value\":{i}}}")
                       permit(principal, action, resource);"#
                )
            })
            .collect();
        let authz = CedarAuthorizer::new(&policies).unwrap();
        let ctx = table_ctx("acme", &["ns"], "t", Action::Read);
        let outcome = authz.evaluate(&ctx).unwrap();
        for _ in 0..20 {
            let again = authz.evaluate(&ctx).unwrap();
            assert_eq!(again.obligations, outcome.obligations);
            assert_eq!(again.matched_policies, outcome.matched_policies);
        }
    }

    /// A `forbid` is not a permit and never voids a filter.
    ///
    /// Forbids restrict regardless of annotation, so counting an unannotated one
    /// as "grants every row" would warn about a policy that does the opposite.
    #[test]
    fn a_forbid_does_not_count_as_a_voiding_permit() {
        let authz = CedarAuthorizer::new(
            r#"
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            forbid(
              principal in Rustberg::Group::"contractors",
              action,
              resource in Rustberg::Tenant::"acme"
            );"#,
        )
        .unwrap();

        assert!(
            authz.broad_permits_over_restrictions().is_empty(),
            "a forbid restricts; it cannot grant the rows a filter excludes"
        );
    }

    // ── Obligations ───────────────────────────────────────────────────────

    #[test]
    fn row_filter_is_carried_from_the_matched_policy() {
        let authz = CedarAuthorizer::new(
            r#"@row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
               permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               );"#,
        )
        .unwrap();

        let AuthzOutcome {
            decision,
            obligations,
            ..
        } = authz
            .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
            .unwrap();

        assert!(decision.is_allowed());
        assert_eq!(
            obligations.row_filters,
            vec![serde_json::json!({ "type": "eq", "term": "region", "value": "EU" })]
        );
        assert!(!obligations.row_filters.is_empty());
    }

    /// Permits grant, so their filters compose as a union.
    #[test]
    fn row_filters_from_several_permits_are_unioned() {
        let authz = CedarAuthorizer::new(
            r#"
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"US\"}")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Namespace::"acme\u{1F}ns"
            );"#,
        )
        .unwrap();

        let obligations = authz
            .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
            .unwrap()
            .obligations;

        assert_eq!(obligations.row_filters.len(), 2);
    }

    /// An unannotated permit grants every row, and unrestricted-OR-anything is
    /// unrestricted. This is correct, and it is the likeliest way a deployment
    /// accidentally grants everything.
    #[test]
    fn unannotated_permit_voids_row_filters() {
        let authz = CedarAuthorizer::new(
            r#"
            @row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Namespace::"acme\u{1F}ns"
            );
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );"#,
        )
        .unwrap();

        let obligations = authz
            .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
            .unwrap()
            .obligations;

        assert!(
            obligations.row_filters.is_empty(),
            "a broad unannotated permit must void the filters, not be ignored"
        );
    }

    /// Masks intersect: a permit that does not mask a column is granting it.
    #[test]
    fn column_masks_are_intersected_not_unioned() {
        let authz = CedarAuthorizer::new(
            r#"
            @column_mask("ssn,email")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Namespace::"acme\u{1F}ns"
            );
            @column_mask("ssn")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );"#,
        )
        .unwrap();

        let obligations = authz
            .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
            .unwrap()
            .obligations;

        assert_eq!(
            obligations.column_masks,
            vec![Mask::columns(["ssn".to_string()])],
            "email is granted by the second permit and must not be withheld"
        );
    }

    /// The mask half of the voiding hazard.
    ///
    /// Masks intersect, so an unannotated permit contributes "withhold nothing"
    /// and the intersection empties. That is exactly as voiding as the row-filter
    /// case, and the load-time check has to report the shape for both or the
    /// quieter half goes unreported.
    #[test]
    fn a_broad_permit_voids_a_column_mask_and_is_reported() {
        let authz = CedarAuthorizer::new(
            r#"
            @column_mask("ssn")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );"#,
        )
        .unwrap();

        assert_eq!(
            authz.broad_permits_over_restrictions(),
            vec![("column_mask", vec!["policy1".to_string()])],
            "a policy set that can void a mask has the same shape as one that can void a filter"
        );

        let obligations = authz
            .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
            .unwrap()
            .obligations;

        assert!(
            obligations.column_masks.is_empty(),
            "the unannotated permit grants every column, so nothing is withheld"
        );
    }

    /// A mask on every matching permit survives; only a *missing* annotation
    /// voids. Otherwise the warning above would fire on correct policy sets.
    #[test]
    fn a_mask_on_every_permit_is_not_voided() {
        let authz = CedarAuthorizer::new(
            r#"
            @column_mask("ssn")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            @column_mask("ssn,email")
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Namespace::"acme\u{1F}ns"
            );"#,
        )
        .unwrap();

        assert!(authz.broad_permits_over_restrictions().is_empty());
        assert_eq!(
            authz
                .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
                .unwrap()
                .obligations
                .column_masks,
            vec![Mask::columns(["ssn".to_string()])]
        );
    }

    // ── Default policies ──────────────────────────────────────────────────

    fn ctx_for(role: &str, tenant: &str, resource_tenant: &str, action: Action) -> AuthzContext {
        AuthzContext::new(
            principal(&[role], tenant),
            Resource::table(resource_tenant, ["ns"], "t"),
            action,
        )
    }

    /// Extracts every ```` ```cedar ```` block from a Markdown document.
    fn cedar_blocks(doc: &str) -> Vec<&str> {
        let mut blocks = Vec::new();
        let mut rest = doc;
        while let Some(start) = rest.find("```cedar\n") {
            rest = &rest[start + "```cedar\n".len()..];
            let end = rest.find("```").expect("unterminated cedar block");
            blocks.push(&rest[..end]);
            rest = &rest[end..];
        }
        blocks
    }

    /// **Every** Cedar policy printed anywhere in the documentation must validate
    /// against the real schema. A policy that does not typecheck is a startup
    /// failure, so publishing one hands the reader a server that will not boot —
    /// and a `permit` that silently never matches is worse still.
    ///
    /// # The file list is discovered, not written down
    ///
    /// The failure mode is a page nobody remembered to add to a list, so there
    /// is no list: this walks the docs directory, as
    /// `documented_toml_matches_the_schema` does, and a page added later is
    /// covered without anyone remembering.
    #[test]
    fn every_documented_policy_validates() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

        let mut files: Vec<std::path::PathBuf> =
            std::fs::read_dir(root.join("site").join("content").join("docs"))
                .expect("read the documentation directory")
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|e| e == "md"))
                .collect();
        files.push(root.join("README.md"));
        // The design notes, which are not part of the published tree and may
        // simply not be here: `concepts/` is gitignored, so a fresh clone has
        // none of this. Discovered rather than listed, like the docs tree above,
        // and skipped when absent rather than required — the same way the
        // optional sources `documented_toml_matches_the_schema` reads are.
        files.extend(
            std::fs::read_dir(root.join("concepts"))
                .into_iter()
                .flatten()
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|e| e == "md")),
        );
        files.sort();

        let mut checked = 0;
        for path in &files {
            let Ok(doc) = crate::utils::read_repo_text(path) else {
                continue;
            };
            let name = path
                .strip_prefix(root)
                .unwrap_or(path.as_path())
                .display()
                .to_string();

            for block in cedar_blocks(&doc) {
                // Schema blocks declare entities and actions; they are not policies.
                if !block.contains("permit(") && !block.contains("forbid(") {
                    continue;
                }
                CedarAuthorizer::new(block).unwrap_or_else(|e| {
                    panic!("policy in {name} does not validate: {e}\n---\n{block}")
                });
                checked += 1;
            }
        }

        // The landing page's example lives in the site template rather than in
        // Markdown, and it is the most-read policy Rustberg publishes — the
        // first thing anyone evaluating the project sees. Checked here so
        // moving it out of a `.md` file did not quietly drop it from the gate.
        checked += validate_landing_page_policies();

        assert!(
            checked >= 10,
            "expected to validate many documented policies, found {checked} — \
             has the block format changed?"
        );
    }

    /// Every policy this project ships or documents never errors, for any
    /// well-formed request — proved by the Cedar analyser, not sampled.
    ///
    /// A policy that raises is denied on every request it raises for, and the
    /// run-time answer to that is a warning from diagnostics. This replaces the
    /// warning with a proof, for everything an operator might copy.
    ///
    /// Needs the cvc5 SMT solver (`CVC5=/path/to/cvc5`), so it is `#[ignore]`d
    /// in the ordinary gate and run by the `policy-analysis` CI job. The
    /// analyser is a dev-dependency: it is in no binary this crate builds.
    #[tokio::test]
    #[ignore = "needs cvc5; run by the policy-analysis CI job"]
    async fn every_shipped_policy_never_errors() {
        use cedar_policy_symcc::{
            CedarSymCompiler, CompiledPolicy, CompiledSchema, solver::LocalSolver,
        };

        let schema = Schema::from_cedarschema_str(SCHEMA).expect("schema").0;
        let mut compiler = CedarSymCompiler::new(
            LocalSolver::cvc5()
                .expect("cvc5 is required: set CVC5 to the path of a cvc5 1.3.1 executable"),
        )
        .expect("compiler");

        // The analyser must be able to say no, or a green run proves nothing.
        let fixture = PolicySet::from_str(
            "permit(principal, action, resource) when { context.utc_hour * 9223372036854775807 > 0 };",
        )
        .expect("fixture parses");

        let mut sources: Vec<(String, String)> = documented_policy_blocks();
        sources.push(("DEFAULT_POLICIES".to_string(), DEFAULT_POLICIES.to_string()));
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        if let Ok(demo) = std::fs::read_to_string(root.join("examples/demo/policies.cedar")) {
            sources.push(("examples/demo/policies.cedar".to_string(), demo));
        }

        let mut proven = 0;
        let mut not_analysed = Vec::new();
        let mut erroring = Vec::new();
        let mut fixture_caught = false;

        let sets: Vec<(String, PolicySet)> = sources
            .into_iter()
            .map(|(name, text)| (name, PolicySet::from_str(&text).expect("parses")))
            .chain(std::iter::once(("fixture".to_string(), fixture)))
            .collect();
        for env in schema.request_envs() {
            let compiled_schema = CompiledSchema::new(&schema).expect("schema compiles");
            for (name, set) in &sets {
                for policy in set.policies() {
                    // Reported by name, never counted as proven.
                    let compiled = match CompiledPolicy::compile(policy, &env, &compiled_schema) {
                        Ok(compiled) => compiled,
                        Err(e) => {
                            not_analysed.push(format!("{name} {}: {e}", policy.id()));
                            continue;
                        }
                    };
                    let never_errors = compiler
                        .check_never_errors_opt(&compiled)
                        .await
                        .expect("solver answers");
                    if name == "fixture" {
                        fixture_caught |= !never_errors;
                    } else if never_errors {
                        proven += 1;
                    } else {
                        erroring.push(format!("{name} {} in {env:?}", policy.id()));
                    }
                }
            }
        }

        assert!(
            fixture_caught,
            "the analyser must catch the deliberately erroring fixture"
        );
        assert!(proven > 0, "no policy was analysed — has discovery broken?");
        assert!(
            erroring.is_empty(),
            "policies that can error: {erroring:#?}"
        );
        assert!(
            not_analysed.is_empty(),
            "policies outside the analysable fragment, by name: {not_analysed:#?}"
        );
    }

    /// Every Cedar policy block in the published docs and the README, by file.
    fn documented_policy_blocks() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(root.join("site/content/docs"))
            .expect("docs")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "md"))
            .collect();
        files.push(root.join("README.md"));
        files.sort();
        let mut out = Vec::new();
        for path in files {
            let Ok(doc) = crate::utils::read_repo_text(&path) else {
                continue;
            };
            for block in cedar_blocks(&doc) {
                if block.contains("permit(") || block.contains("forbid(") {
                    out.push((
                        path.strip_prefix(root)
                            .unwrap_or(&path)
                            .display()
                            .to_string(),
                        block.to_string(),
                    ));
                }
            }
        }
        out
    }

    /// Validates the Cedar sample printed on the site's landing page.
    ///
    /// It is inside an HTML template, so the block is delimited by
    /// `class="language-cedar"` rather than by a fence, and the three characters
    /// Cedar's comparison operators need are HTML-escaped.
    fn validate_landing_page_policies() -> usize {
        let template =
            crate::utils::normalize_newlines(include_str!("../../site/templates/index.html"));

        let mut checked = 0;
        for block in template.split("<code class=\"language-cedar\">").skip(1) {
            let block = block
                .split("</code>")
                .next()
                .expect("an opened code block is closed")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");

            CedarAuthorizer::new(&block).unwrap_or_else(|e| {
                panic!("policy on the landing page does not validate: {e}\n---\n{block}")
            });
            checked += 1;
        }

        assert!(
            checked > 0,
            "the landing page must still carry a Cedar example; if it moved, \
             point this at wherever it went rather than deleting the check"
        );
        checked
    }

    /// The schema block printed in the docs must be the schema the binary uses.
    /// A drifted copy teaches readers to write policies against attributes that
    /// do not exist.
    #[test]
    fn documented_schema_matches_the_real_one() {
        let doc = crate::utils::normalize_newlines(include_str!(
            "../../site/content/docs/authorization.md"
        ));
        let documented = cedar_blocks(&doc)
            .into_iter()
            .find(|b| b.contains("entity Namespace"))
            .expect("the authorization page must print the schema");

        let normalise = |s: &str| {
            s.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .replace(", ", ",")
        };

        assert_eq!(
            normalise(documented),
            normalise(SCHEMA),
            "the schema in docs/authorization.md has drifted from SCHEMA"
        );
    }

    #[test]
    fn default_policies_validate() {
        CedarAuthorizer::with_default_policies().unwrap();
    }

    #[test]
    fn default_admin_may_do_anything_in_own_tenant() {
        let authz = CedarAuthorizer::with_default_policies().unwrap();
        for action in [Action::Read, Action::Create, Action::Update, Action::Delete] {
            assert!(
                authz
                    .evaluate(&ctx_for("admin", "acme", "acme", action.clone()))
                    .unwrap()
                    .decision
                    .is_allowed(),
                "admin denied {action}"
            );
        }
    }

    /// Tenant isolation is expressed by the policies themselves, so it holds
    /// without a separate isolation layer running alongside the engine.
    #[test]
    fn default_policies_deny_across_tenants() {
        let authz = CedarAuthorizer::with_default_policies().unwrap();
        assert!(
            authz
                .evaluate(&ctx_for("admin", "acme", "other", Action::Read))
                .unwrap()
                .decision
                .is_denied()
        );
    }

    #[test]
    fn default_reader_cannot_write() {
        let authz = CedarAuthorizer::with_default_policies().unwrap();
        assert!(
            authz
                .evaluate(&ctx_for("reader", "acme", "acme", Action::Read))
                .unwrap()
                .decision
                .is_allowed()
        );
        assert!(
            authz
                .evaluate(&ctx_for("reader", "acme", "acme", Action::Create))
                .unwrap()
                .decision
                .is_denied()
        );
    }

    /// Preserved from the roles this replaces: a writer may create and update
    /// but not drop.
    #[test]
    fn default_writer_may_not_delete() {
        let authz = CedarAuthorizer::with_default_policies().unwrap();
        assert!(
            authz
                .evaluate(&ctx_for("writer", "acme", "acme", Action::Create))
                .unwrap()
                .decision
                .is_allowed()
        );
        assert!(
            authz
                .evaluate(&ctx_for("writer", "acme", "acme", Action::Delete))
                .unwrap()
                .decision
                .is_denied()
        );
    }

    #[test]
    fn unknown_role_gets_nothing() {
        let authz = CedarAuthorizer::with_default_policies().unwrap();
        assert!(
            authz
                .evaluate(&ctx_for("intern", "acme", "acme", Action::Read))
                .unwrap()
                .decision
                .is_denied()
        );
    }

    #[test]
    fn denied_request_carries_no_obligations() {
        let authz = CedarAuthorizer::empty().unwrap();
        let obligations = authz
            .evaluate(&table_ctx("acme", &["ns"], "t", Action::Read))
            .unwrap()
            .obligations;
        assert_eq!(obligations, Obligations::default());
    }

    // ── Request context: source address ───────────────────────────────────

    /// A policy conditioned on the source address is what makes "only from inside
    /// the VPC" expressible. The schema declares `source_ip` as an optional
    /// `ipaddr`, so `isInRange` works on it.
    #[test]
    fn policy_can_condition_on_the_source_address() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               ) when {
                 context has source_ip && context.source_ip.isInRange(ip("10.0.0.0/8"))
               };"#,
        )
        .unwrap();

        let inside = table_ctx("acme", &["ns"], "t", Action::Read)
            .with_request(RequestContext::from_ip("10.1.2.3".parse().unwrap()));
        assert!(authz.evaluate(&inside).unwrap().decision.is_allowed());

        let outside = table_ctx("acme", &["ns"], "t", Action::Read)
            .with_request(RequestContext::from_ip("203.0.113.7".parse().unwrap()));
        assert!(authz.evaluate(&outside).unwrap().decision.is_denied());
    }

    /// The shape from the design docs: a blanket `forbid` that an address range
    /// exempts. This is the one that matters most, because getting the optional
    /// attribute wrong here fails *open* — an `unless` on a missing attribute
    /// would exempt every request.
    #[test]
    fn forbid_unless_in_range_denies_when_the_address_is_unknown() {
        let authz = CedarAuthorizer::new(
            r#"
            permit(
              principal in Rustberg::Group::"analysts",
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            );
            forbid(
              principal,
              action == Rustberg::Action::"Read",
              resource in Rustberg::Tenant::"acme"
            ) unless {
              context has source_ip && context.source_ip.isInRange(ip("10.0.0.0/8"))
            };"#,
        )
        .unwrap();

        // In range: the forbid is exempted, the permit stands.
        let inside = table_ctx("acme", &["ns"], "t", Action::Read)
            .with_request(RequestContext::from_ip("10.9.9.9".parse().unwrap()));
        assert!(authz.evaluate(&inside).unwrap().decision.is_allowed());

        // Out of range: forbidden.
        let outside = table_ctx("acme", &["ns"], "t", Action::Read)
            .with_request(RequestContext::from_ip("198.51.100.1".parse().unwrap()));
        assert!(authz.evaluate(&outside).unwrap().decision.is_denied());

        // No address at all — an in-process call. The exemption must NOT apply,
        // or an embedding host silently bypasses every address-scoped forbid.
        let unknown = table_ctx("acme", &["ns"], "t", Action::Read);
        assert!(
            authz.evaluate(&unknown).unwrap().decision.is_denied(),
            "an absent source address must not exempt an address-scoped forbid"
        );
    }

    /// IPv6 must work, not just IPv4: an operator behind a v6 load balancer would
    /// otherwise find every address-conditioned policy failing shut.
    #[test]
    fn source_address_supports_ipv6() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               ) when {
                 context has source_ip && context.source_ip.isInRange(ip("2001:db8::/32"))
               };"#,
        )
        .unwrap();

        let inside = table_ctx("acme", &["ns"], "t", Action::Read)
            .with_request(RequestContext::from_ip("2001:db8::1".parse().unwrap()));
        assert!(authz.evaluate(&inside).unwrap().decision.is_allowed());

        let outside = table_ctx("acme", &["ns"], "t", Action::Read)
            .with_request(RequestContext::from_ip("2001:dead::1".parse().unwrap()));
        assert!(authz.evaluate(&outside).unwrap().decision.is_denied());
    }

    /// The default policies must not read the address, or every deployment would
    /// depend on the proxy configuration being right.
    #[test]
    fn default_policies_do_not_depend_on_the_address() {
        let authz = CedarAuthorizer::with_default_policies().unwrap();
        let no_address = ctx_for("reader", "acme", "acme", Action::Read);
        assert!(authz.evaluate(&no_address).unwrap().decision.is_allowed());
    }

    // ── The trait surface ─────────────────────────────────────────────────

    /// `decide` is the required method and must carry obligations through, since
    /// dropping them is exactly the bug this trait shape exists to prevent.
    /// Cedar's contract is that a policy which *errors* contributes nothing and
    /// is reported in the diagnostics — not that the request is denied. So a
    /// `forbid` whose condition raises is simply not applied, and without the
    /// check in `evaluate` the request it was written to stop is allowed.
    ///
    /// Cedar's validator closes some of this class — it refuses an extension
    /// constructor over a non-literal, so `ip(principal.tenant)` never loads —
    /// but not the arithmetic: `Long` addition typechecks and overflows at run
    /// time. That is the shape of the whole class. Well-typed, load-validated,
    /// and fatal only once a request reaches it.
    #[tokio::test]
    async fn a_forbid_that_cannot_evaluate_denies_rather_than_being_skipped() {
        let authz = CedarAuthorizer::new(
            r#"permit(
                 principal,
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               );
               forbid(
                 principal,
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               ) when { context.utc_hour + 9223372036854775807 + 9223372036854775807 > 0 };"#,
        )
        .expect("both policies typecheck against the schema");

        let outcome = authz
            .decide(&table_ctx("acme", &["ns"], "t", Action::Read))
            .await;

        assert!(
            !outcome.decision.is_allowed(),
            "a forbid Cedar could not evaluate was skipped, so the permit decided the \
             request — evaluation error must deny"
        );
    }

    #[tokio::test]
    async fn decide_carries_obligations_through_the_trait() {
        let authz = CedarAuthorizer::new(
            r#"@row_filter("{\"type\":\"eq\",\"term\":\"region\",\"value\":\"EU\"}")
               permit(
                 principal in Rustberg::Group::"analysts",
                 action == Rustberg::Action::"Read",
                 resource in Rustberg::Tenant::"acme"
               );"#,
        )
        .unwrap();

        let AuthzOutcome {
            decision,
            obligations,
            ..
        } = authz
            .decide(&table_ctx("acme", &["ns"], "t", Action::Read))
            .await;

        assert!(decision.is_allowed());
        assert!(
            !obligations.is_empty(),
            "obligations were dropped crossing the trait boundary"
        );

        assert_eq!(
            obligations.row_filters,
            vec![serde_json::json!({ "type": "eq", "term": "region", "value": "EU" })]
        );
    }

    /// The client's `User-Agent` is recorded and never consulted — the REST spec
    /// says a server must not authorize on it — so no policy can even name it.
    #[test]
    fn no_policy_can_read_the_user_agent() {
        let refused = CedarAuthorizer::new(
            r#"permit(principal, action, resource) when { context.user_agent == "Trino" };"#,
        );
        assert!(
            refused.is_err(),
            "a policy reading the user agent must not install"
        );
    }
}

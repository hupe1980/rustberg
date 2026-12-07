//! The authorization vocabulary: what is being accessed, by whom, and how the
//! answer is reported.
//!
//! The types here are deliberately independent of Cedar. [`CedarAuthorizer`] is
//! the only implementation that ships, but keeping the vocabulary separate is
//! what lets an embedding host substitute its own decision procedure without
//! reimplementing the resource model.
//!
//! [`CedarAuthorizer`]: super::CedarAuthorizer

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::labels::{LabelSelector, Labels};

use super::error::{AuthError, Result};
use super::principal::Principal;

// ============================================================================
// Resource and Action Types
// ============================================================================

/// Types of resources that can be protected.
///
/// One variant per thing the catalog API can actually name. Variants for
/// snapshots, references and API keys existed here once and were never
/// constructed: the endpoints that would have used them authorize against the
/// containing table, and API keys are configuration rather than a resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceType {
    /// The catalog itself, addressed as the tenant root.
    Catalog,
    /// A namespace within the catalog.
    Namespace,
    /// A table within a namespace.
    Table,
    /// A view within a namespace.
    View,
    /// The tenant's policy set.
    ///
    /// Policy is itself a protected resource, or the model is circular: whoever
    /// can write policy can grant themselves anything, so "may you change the
    /// rules" has to be one of the rules.
    PolicySet,
}

impl std::fmt::Display for ResourceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResourceType::Catalog => write!(f, "catalog"),
            ResourceType::Namespace => write!(f, "namespace"),
            ResourceType::Table => write!(f, "table"),
            ResourceType::View => write!(f, "view"),
            ResourceType::PolicySet => write!(f, "policy_set"),
        }
    }
}

/// Actions that can be performed on resources.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Load namespace, table or view metadata.
    Read,
    /// Create a namespace, table or view; register a table.
    Create,
    /// Commit to a table, update properties, rename.
    Update,
    /// Drop a namespace, table or view.
    Delete,
    /// List the children of a namespace or of the catalog.
    List,
    /// Administrative operations.
    Manage,
}

impl Action {
    /// The name this action has in a Cedar policy.
    ///
    /// `Rustberg::Action::"Read"` is what an operator writes, so `Read` is what
    /// an audit record naming a decision has to say — a record spelling it
    /// `read` cannot be grepped against the policy file it came from, which is
    /// the one thing somebody holding a denial record wants to do with it.
    ///
    /// Defined here rather than in the Cedar adapter because two callers read
    /// it: the adapter builds the entity id from it, and the audit trail names
    /// the action with it. One definition, so the two cannot disagree.
    pub const fn cedar_name(&self) -> &'static str {
        match self {
            Action::Read => "Read",
            Action::List => "List",
            Action::Create => "Create",
            Action::Update => "Update",
            Action::Delete => "Delete",
            Action::Manage => "Manage",
        }
    }
}

/// Lower-case, for prose: "Not permitted to update table 'x'".
///
/// Deliberately not [`Action::cedar_name`]. This one goes in a sentence and that
/// one is an identifier, and the moment they were the same function one of the
/// two uses read wrong.
impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Action::Read => write!(f, "read"),
            Action::Create => write!(f, "create"),
            Action::Update => write!(f, "update"),
            Action::Delete => write!(f, "delete"),
            Action::List => write!(f, "list"),
            Action::Manage => write!(f, "manage"),
        }
    }
}

/// A specific resource instance being accessed.
#[derive(Debug, Clone)]
pub struct Resource {
    /// Type of the resource.
    pub resource_type: ResourceType,
    /// Tenant that owns the resource.
    ///
    /// This is the *recorded owner* read from the namespace, never the caller's
    /// own tenant — otherwise every caller would authorize against a resource
    /// tree it had named itself.
    pub tenant_id: String,
    /// Namespace path, absent for the catalog root.
    pub namespace: Option<Vec<String>>,
    /// Table or view name, absent for a namespace or the catalog root.
    pub name: Option<String>,
    /// A table's object labels, which policy reads as entity tags.
    pub tags: std::collections::BTreeMap<String, String>,
}

impl Resource {
    /// The catalog root for a tenant.
    pub fn catalog(tenant_id: impl Into<String>) -> Self {
        Self {
            resource_type: ResourceType::Catalog,
            tenant_id: tenant_id.into(),
            namespace: None,
            name: None,
            tags: std::collections::BTreeMap::new(),
        }
    }

    /// The tenant's policy set.
    ///
    /// Read with [`Action::Read`] and changed with [`Action::Manage`]. There is
    /// no separate action pair: `Manage` already means "administer this thing",
    /// and adding `WritePolicy` would leave every existing policy that grants
    /// `Manage` silently not covering the most privileged operation there is.
    pub fn policy_set(tenant_id: impl Into<String>) -> Self {
        Self {
            resource_type: ResourceType::PolicySet,
            tenant_id: tenant_id.into(),
            namespace: None,
            name: None,
            tags: std::collections::BTreeMap::new(),
        }
    }

    /// A namespace.
    pub fn namespace(
        tenant_id: impl Into<String>,
        namespace: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            resource_type: ResourceType::Namespace,
            tenant_id: tenant_id.into(),
            namespace: Some(namespace.into_iter().map(|s| s.into()).collect()),
            name: None,
            tags: std::collections::BTreeMap::new(),
        }
    }

    /// A table.
    pub fn table(
        tenant_id: impl Into<String>,
        namespace: impl IntoIterator<Item = impl Into<String>>,
        table_name: impl Into<String>,
    ) -> Self {
        Self {
            resource_type: ResourceType::Table,
            tenant_id: tenant_id.into(),
            namespace: Some(namespace.into_iter().map(|s| s.into()).collect()),
            name: Some(table_name.into()),
            tags: std::collections::BTreeMap::new(),
        }
    }

    /// A view.
    pub fn view(
        tenant_id: impl Into<String>,
        namespace: impl IntoIterator<Item = impl Into<String>>,
        view_name: impl Into<String>,
    ) -> Self {
        Self {
            resource_type: ResourceType::View,
            tenant_id: tenant_id.into(),
            namespace: Some(namespace.into_iter().map(|s| s.into()).collect()),
            name: Some(view_name.into()),
            tags: std::collections::BTreeMap::new(),
        }
    }

    /// The same resource carrying `tags`.
    #[must_use]
    pub fn with_tags(mut self, tags: std::collections::BTreeMap<String, String>) -> Self {
        self.tags = tags;
        self
    }

    /// Returns the full resource path as a string, for logs and audit records.
    pub fn path(&self) -> String {
        let mut parts = vec![self.tenant_id.clone()];

        if let Some(namespace) = &self.namespace {
            parts.extend(namespace.clone());
        }

        if let Some(name) = &self.name {
            parts.push(name.clone());
        }

        parts.join("/")
    }
}

// ============================================================================
// Request Context
// ============================================================================

/// Per-request facts a policy may read.
///
/// This is what makes conditional policies possible: without it a policy can
/// only speak about identity and resource, so "not from outside the VPC" or
/// "outside business hours" cannot be written at all.
///
/// It is deliberately a small fixed struct rather than a string map. Cedar
/// validates policies against a schema, and a schema can only declare
/// attributes that are known — an open-ended map would either go unvalidated or
/// have to be typed as strings, which would make `isInRange` on an address
/// impossible.
#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    /// Address the request arrived from, when one could be established.
    ///
    /// `None` for in-process calls through the library, where there is no
    /// connection. A policy conditioned on the address then fails closed, which
    /// is the safe direction.
    pub source_ip: Option<IpAddr>,
    /// Correlation id, echoed to the client as `X-Request-Id`.
    ///
    /// Carried so an audit record and an application log line can be joined.
    /// Not readable from a policy: it is chosen per request and means nothing to
    /// an authorization decision.
    pub request_id: Option<String>,
    /// The `x-request-id` the client sent, kept beside the server's own and
    /// never in place of it.
    pub client_request_id: Option<String>,
    /// Views this load arrived through, outermost first, from `referenced-by`.
    ///
    /// Empty when the client sent none, or sent one this server would not
    /// repeat into a record ([`crate::names::parse_view_chain`]).
    ///
    /// **A claim, never a grant**, and deliberately not readable from a policy.
    /// The caller writes it, so a chain that granted anything would be a caller
    /// granting itself something; every load is authorized against the caller on
    /// its own, and this only ever answers *how did the request say it got
    /// here*. Same standing as [`request_id`](Self::request_id) — recorded,
    /// never consulted.
    pub referenced_by: Vec<String>,
    /// Why the caller reads: a purpose its credential attests, selected by the
    /// `Rustberg-Purpose` header when it attests several. Policy reads it as
    /// `context.purpose`; absent when the credential states none.
    pub purpose: Option<String>,
    /// The client's `User-Agent`. Recorded, never consulted: the REST spec says a
    /// server must not authorize on it, so it is not in Cedar's context.
    pub user_agent: Option<String>,
    /// The approved grant this `Read` is made under, by id: set by the guard
    /// only while one matches the caller, the table and [`purpose`](Self::purpose).
    /// Policy reads it as `context.grant`, and only on `Read` — a grant never
    /// reaches a write, whatever the permit that tests it says.
    pub grant: Option<String>,
}

impl RequestContext {
    /// A context carrying a source address.
    pub fn from_ip(source_ip: IpAddr) -> Self {
        Self {
            source_ip: Some(source_ip),
            request_id: None,
            client_request_id: None,
            referenced_by: Vec::new(),
            purpose: None,
            user_agent: None,
            grant: None,
        }
    }

    /// Attaches the view chain a `referenced-by` parameter named.
    #[must_use]
    pub fn with_referenced_by(mut self, chain: Vec<String>) -> Self {
        self.referenced_by = chain;
        self
    }

    /// Attaches the correlation id.
    pub fn with_request_id(mut self, id: impl Into<String>) -> Self {
        self.request_id = Some(id.into());
        self
    }
}

// ============================================================================
// Authorization Context
// ============================================================================

/// Everything a decision is made from: principal, action, resource, request.
#[derive(Debug, Clone)]
pub struct AuthzContext {
    /// The principal making the request.
    pub principal: Principal,
    /// The resource being accessed.
    pub resource: Resource,
    /// The action being performed.
    pub action: Action,
    /// Per-request facts a policy may read.
    pub request: RequestContext,
}

impl AuthzContext {
    /// Creates an authorization context with no request facts.
    ///
    /// Use this for in-process calls. A policy conditioned on the source
    /// address will not be satisfiable, and therefore fails closed.
    pub fn new(principal: Principal, resource: Resource, action: Action) -> Self {
        Self {
            principal,
            resource,
            action,
            request: RequestContext::default(),
        }
    }

    /// Attaches the request facts a policy may read.
    pub fn with_request(mut self, request: RequestContext) -> Self {
        self.request = request;
        self
    }

    /// Returns the same context re-aimed at a different action.
    ///
    /// Used where one request needs two decisions — a rename needs `Update` on
    /// the source and `Create` on the destination, and a load needs to know
    /// whether `Update` is also permitted before choosing what credential to
    /// vend.
    pub fn for_action(&self, action: Action) -> Self {
        Self {
            action,
            ..self.clone()
        }
    }

    /// Returns the same context re-aimed at a different resource.
    ///
    /// Used by the list endpoints, which evaluate one decision per candidate
    /// child against an otherwise identical context.
    pub fn for_resource(&self, resource: Resource) -> Self {
        Self {
            resource,
            ..self.clone()
        }
    }
}

// ============================================================================
// Authorization Decision
// ============================================================================

/// Result of an authorization check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzDecision {
    /// Access is allowed.
    Allow,
    /// Access is denied with a reason.
    Deny(String),
}

impl AuthzDecision {
    /// Returns true if access is allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, AuthzDecision::Allow)
    }

    /// Returns true if access is denied.
    pub fn is_denied(&self) -> bool {
        matches!(self, AuthzDecision::Deny(_))
    }

    /// Converts to a Result, returning Err with AuthError::Forbidden if denied.
    pub fn into_result(self) -> Result<()> {
        match self {
            AuthzDecision::Allow => Ok(()),
            AuthzDecision::Deny(reason) => Err(AuthError::Forbidden(reason)),
        }
    }
}

// ============================================================================
// Obligations
// ============================================================================

/// Conditions attached to an allow decision.
///
/// A policy engine answers yes or no; an *obligation* is the "yes, but" —
/// permitted, subject to a restriction the enforcement point has to apply. Cedar
/// has no obligations of its own, so the Cedar authorizer carries them as
/// annotations on the policies that matched.
///
/// # What Rustberg does with them
///
/// **It applies the row filter when planning.** A scan plan is built from the
/// client's filter conjoined with what policy permits, so a restricted caller is
/// told about fewer files, and the residual on every task carries both halves
/// ([`plan`](crate::catalog::v1::plan)).
///
/// **It refuses broad storage access.** Once an engine holds a file URL and a
/// credential it reads every row and every column in that file, so a filter
/// cannot be enforced by *describing* it. An obligation therefore makes a table
/// unvendable: the metadata is returned, and neither a vended credential nor a
/// signer block is issued. A plan that could not carry the restriction — a
/// `@column_mask` over a partition column — is refused on the same rule.
///
/// **And it narrows what is left to the planned set.** Such a table is pinned to
/// server-side planning and its planned files come back as pre-signed URLs, so
/// what the caller can fetch is exactly what the filter selected
/// ([`restrictions`](crate::catalog::v1::restrictions)).
///
/// The restriction is also published to the client, which is the only thing that
/// reaches an engine reading with its own storage credentials — and is
/// cooperative, as that implies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Obligations {
    /// Row filters, to be combined as a disjunction.
    ///
    /// Each is an Iceberg [JSON predicate](crate::predicate), so it can be
    /// *applied* — the planner ORs them together and conjoins the result with
    /// the client's own filter. An opaque string could only be reported.
    ///
    /// Permits grant, so a caller sees the **union** of what the matching
    /// permits allow. An empty set means unrestricted — which is why a single
    /// unannotated permit voids the filters of every other matching permit.
    pub row_filters: Vec<serde_json::Value>,
    /// What each matching permit withholds; a field is withheld only if
    /// **every** entry selects it.
    ///
    /// Intersected, because a permit that does not mask a field is granting it,
    /// and a union would withhold something the caller was granted. Kept per
    /// permit rather than pre-intersected, because a label selects field-ids that
    /// only the table knows: `ssn` from one permit and `classification=pii` from
    /// another both withhold `ssn` when it carries that label, and the two
    /// selectors share no element. Empty means no column is withheld.
    pub column_masks: Vec<Mask>,
}

/// One permit's column mask: columns by name, fields by label.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mask {
    /// Column paths from `@column_mask`, resolved against the table's schema.
    pub columns: BTreeSet<String>,
    /// Selectors from `@mask_label`, until [`Obligations::settle_labels`]
    /// resolves them.
    pub labels: BTreeSet<LabelSelector>,
    /// Field-ids the labels selected on the table being decided.
    pub field_ids: BTreeSet<i32>,
}

impl Mask {
    /// A mask naming these columns.
    pub fn columns<I: IntoIterator<Item = S>, S: Into<String>>(columns: I) -> Self {
        Self {
            columns: columns.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// True when this permit withholds nothing.
    pub fn is_empty(&self) -> bool {
        self.columns.is_empty() && self.labels.is_empty() && self.field_ids.is_empty()
    }

    fn render(&self) -> Vec<String> {
        self.columns
            .iter()
            .cloned()
            .chain(self.labels.iter().map(|l| format!("label {l}")))
            .chain(self.field_ids.iter().map(|id| format!("field-id {id}")))
            .collect()
    }
}

impl Obligations {
    /// True when nothing qualifies the grant.
    ///
    /// The common case by far, and the fast path: a table with no row or column
    /// policy is delegatable and needs no further thought.
    pub fn is_empty(&self) -> bool {
        self.row_filters.is_empty() && self.column_masks.is_empty()
    }

    /// True when at least one matching permit imposed no row filter, so the
    /// caller may see every row.
    pub fn rows_unrestricted(&self) -> bool {
        self.row_filters.is_empty()
    }

    /// Builds the mask list from each matching permit's mask, in Cedar's order.
    ///
    /// Any permit withholding nothing voids every mask. Without label selectors
    /// the names are intersected here, so the common case stays one set.
    pub fn intersect_masks(per_permit: Vec<Mask>) -> Vec<Mask> {
        if per_permit.is_empty() || per_permit.iter().any(Mask::is_empty) {
            return Vec::new();
        }
        if per_permit
            .iter()
            .all(|m| m.labels.is_empty() && m.field_ids.is_empty())
        {
            let columns = per_permit
                .into_iter()
                .map(|m| m.columns)
                .reduce(|acc, next| acc.intersection(&next).cloned().collect())
                .unwrap_or_default();
            return if columns.is_empty() {
                Vec::new()
            } else {
                vec![Mask {
                    columns,
                    ..Mask::default()
                }]
            };
        }
        let mut masks = per_permit;
        masks.sort();
        masks.dedup();
        masks
    }

    /// Resolves every `@mask_label` selector against the table's field labels.
    ///
    /// Called once the table is known, before anything reads the masks. A label
    /// mask that selects no field of this table withholds nothing here, so it
    /// voids the intersection exactly as an unmasked permit would — and a table
    /// none of whose fields is labelled stays unrestricted rather than being
    /// refused a credential for a classification it does not carry.
    pub fn settle_labels(&mut self, labels: &Labels) {
        if self.column_masks.iter().all(|m| m.labels.is_empty()) {
            return;
        }
        let masks = std::mem::take(&mut self.column_masks)
            .into_iter()
            .map(|mut mask| {
                for selector in std::mem::take(&mut mask.labels) {
                    mask.field_ids.extend(labels.select(&selector));
                }
                mask
            })
            .collect();
        self.column_masks = Self::intersect_masks(masks);
    }

    /// A stable digest of *which* restrictions apply, for cache validators.
    ///
    /// [`is_empty`](Self::is_empty) answers whether a table is restricted at all,
    /// which is what the signer block depends on. It is not enough for an `ETag`
    /// once the response carries the restrictions themselves: two principals both
    /// restricted — one to `region = 'EU'`, one to `region = 'US'` — would hold
    /// one tag for two different documents, and a client multiplexing identities
    /// against one cache would revalidate as the second and be handed the first's
    /// filter. A query engine's coordinator is exactly that client.
    ///
    /// Sorted before hashing because the order Cedar reports matching policies in
    /// is not part of the meaning, and letting it vary would churn the validator
    /// for no change in what it names.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};

        let mut filters: Vec<String> = self
            .row_filters
            .iter()
            .map(|filter| filter.to_string())
            .collect();
        filters.sort_unstable();
        let masks: Vec<String> = self
            .column_masks
            .iter()
            .map(|mask| mask.render().join("\u{1}"))
            .collect();

        let mut hasher = Sha256::new();
        for filter in &filters {
            hasher.update(filter.as_bytes());
            // A byte neither a JSON document nor a column name can contain, so
            // no two different lists hash the same concatenation.
            hasher.update([0u8]);
        }
        hasher.update([1u8]);
        for mask in &masks {
            hasher.update(mask.as_bytes());
            hasher.update([0u8]);
        }

        hasher
            .finalize()
            .iter()
            .take(16)
            .fold(String::with_capacity(32), |mut out, byte| {
                use std::fmt::Write;
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    /// A one-line description of what is restricted, for logs and error bodies.
    ///
    /// Names the restricted columns but never the filter expressions: a filter
    /// can embed the values it compares against (`region == 'EU'`), and echoing
    /// it to a caller that was just refused a credential leaks the shape of the
    /// policy that refused it.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.row_filters.is_empty() {
            parts.push(format!("{} row filter(s)", self.row_filters.len()));
        }
        if !self.column_masks.is_empty() {
            let alternatives: Vec<String> = self
                .column_masks
                .iter()
                .map(|mask| mask.render().join(", "))
                .collect();
            parts.push(format!("masked column(s): {}", alternatives.join(" ∩ ")));
        }
        if parts.is_empty() {
            "no restrictions".to_string()
        } else {
            parts.join("; ")
        }
    }
}

// ============================================================================
// Authorizer Trait
// ============================================================================

/// One authorization decision, and everything the audit trail needs to explain it.
///
/// # Why the matched policies travel with the decision
///
/// "Permitted" and "denied" are the least useful halves of an audit record. The
/// question an operator actually arrives with is *why* — which rule did this,
/// and was that rule the one they thought they were writing. A record that
/// cannot answer that is a log line, not a governance deliverable.
///
/// Cedar already knows: its diagnostics name the policies that produced the
/// result. Carrying them here means no implementation can forget to surface
/// them, exactly as [`Obligations`] does for row filters.
#[derive(Debug, Clone)]
pub struct AuthzOutcome {
    /// Permit or deny.
    pub decision: AuthzDecision,
    /// Restrictions the matching permits attached to the grant.
    pub obligations: Obligations,
    /// Ids of the policies that produced this result.
    ///
    /// On a permit, the permits that matched. On a denial, the *forbids* that
    /// matched — and an **empty** list on a denial is itself the answer: nothing
    /// forbade the request, nothing permitted it either, and it failed closed.
    /// Those are different situations to debug and the record distinguishes
    /// them.
    pub matched_policies: Vec<String>,
}

impl AuthzOutcome {
    /// A permit carrying no obligations and naming no policy.
    ///
    /// For authorizers that do not evaluate policy at all.
    pub fn allow() -> Self {
        Self {
            decision: AuthzDecision::Allow,
            obligations: Obligations::default(),
            matched_policies: Vec::new(),
        }
    }

    /// A denial with `reason`, naming no policy.
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: AuthzDecision::Deny(reason.into()),
            obligations: Obligations::default(),
            matched_policies: Vec::new(),
        }
    }

    /// Whether the request was permitted.
    pub fn is_allowed(&self) -> bool {
        self.decision.is_allowed()
    }

    /// Whether the denial was the default rather than an explicit `forbid`.
    ///
    /// Deny-by-default and deny-by-rule look identical to a client and are
    /// entirely different to whoever has to fix the policy set.
    pub fn is_default_deny(&self) -> bool {
        self.decision.is_denied() && self.matched_policies.is_empty()
    }
}

/// Trait for authorization implementations.
///
/// [`decide`](Self::decide) is the single required method, and it returns an
/// [`AuthzOutcome`] rather than a bare decision. That shape is deliberate: an
/// implementation cannot forget to surface a row filter, a column mask, or the
/// policy that produced the result, and a caller that wants to ignore one has
/// to say so explicitly. A convenience method that dropped them would make
/// `@row_filter` silently ineffective and the audit trail silently uninformative.
#[async_trait]
pub trait Authorizer: Send + Sync {
    /// Decides `ctx`, returning the obligations and the policies that matched.
    ///
    /// Obligations are empty for a denial: nothing was granted, so there is
    /// nothing to qualify.
    async fn decide(&self, ctx: &AuthzContext) -> AuthzOutcome;

    /// An identifier for the policy set in force, recorded with every decision.
    ///
    /// Two records carrying the same version were evaluated against the same
    /// rules, which is what makes a decision reproducible after the policies
    /// have moved on. `None` when the authorizer evaluates no policy.
    fn policy_set_version(&self) -> Option<String> {
        None
    }

    /// Whether `ctx` is permitted, with no record written.
    ///
    /// For questions the *server* asks on its own behalf rather than on the
    /// client's: "should this row appear in the listing?", "is this resource
    /// visible at all, so that a denial can be reported as `404` rather than
    /// `403`?" A denial there is an ordinary outcome and not a security event,
    /// and one record per row scanned would bury the real ones.
    ///
    /// It is **not** for a question whose answer widens what the caller walks
    /// away with. Deciding whether a vended credential may write, or whether a
    /// signature covers a `DeleteObjects`, is a grant; those go through
    /// [`Authorized::also_permits`](crate::catalog::v1::guard::Authorized::also_permits),
    /// which records.
    async fn permits(&self, ctx: &AuthzContext) -> bool {
        self.decide(ctx).await.is_allowed()
    }
}

// ============================================================================
// Fixed-answer authorizers
// ============================================================================

/// Authorizer that allows every request, with no obligations.
///
/// This is what `--no-auth` installs. It is not a fallback: the builder selects
/// it only when authentication is off, and never as a default when Cedar policy
/// construction fails.
pub struct AllowAllAuthorizer;

#[async_trait]
impl Authorizer for AllowAllAuthorizer {
    async fn decide(&self, _ctx: &AuthzContext) -> AuthzOutcome {
        AuthzOutcome::allow()
    }
}

/// Authorizer that denies every request.
pub struct DenyAllAuthorizer;

#[async_trait]
impl Authorizer for DenyAllAuthorizer {
    async fn decide(&self, _ctx: &AuthzContext) -> AuthzOutcome {
        AuthzOutcome::deny("Access denied by default policy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::principal::{AuthMethod, PrincipalBuilder, PrincipalType};
    use std::net::Ipv4Addr;

    fn test_principal(roles: Vec<&str>, tenant: &str) -> Principal {
        let mut builder = PrincipalBuilder::new(
            "test-user",
            "Test User",
            PrincipalType::User,
            tenant,
            AuthMethod::ApiKey,
        );
        for role in roles {
            builder = builder.with_role(role);
        }
        builder.build()
    }

    fn ctx() -> AuthzContext {
        AuthzContext::new(
            test_principal(vec!["reader"], "tenant-1"),
            Resource::table("tenant-1", ["ns"], "t"),
            Action::Read,
        )
    }

    // ── Fixed-answer authorizers ──────────────────────────────────────────

    #[tokio::test]
    async fn allow_all_permits_and_imposes_nothing() {
        let AuthzOutcome {
            decision,
            obligations,
            ..
        } = AllowAllAuthorizer.decide(&ctx()).await;
        assert!(decision.is_allowed());
        assert!(obligations.is_empty());
    }

    #[tokio::test]
    async fn deny_all_refuses() {
        assert!(DenyAllAuthorizer.decide(&ctx()).await.decision.is_denied());
        assert!(!DenyAllAuthorizer.permits(&ctx()).await);
    }

    /// `decide` returns the obligations rather than dropping them. Dropping
    /// them is what made `@row_filter` silently ineffective.
    #[tokio::test]
    async fn decide_surfaces_obligations() {
        let outcome = AllowAllAuthorizer.decide(&ctx()).await;
        assert!(outcome.is_allowed());
        assert!(outcome.obligations.is_empty());
    }

    // ── Context re-aiming ─────────────────────────────────────────────────

    /// Re-aiming preserves the principal and the request facts, or a follow-up
    /// question would be answered for a different caller.
    #[test]
    fn for_action_preserves_principal_and_request() {
        let base = ctx().with_request(RequestContext::from_ip(Ipv4Addr::new(10, 0, 0, 1).into()));
        let updated = base.for_action(Action::Update);

        assert_eq!(updated.action, Action::Update);
        assert_eq!(updated.principal.id(), base.principal.id());
        assert_eq!(updated.request.source_ip, base.request.source_ip);
        assert_eq!(updated.resource.path(), base.resource.path());
    }

    #[test]
    fn for_resource_preserves_action_and_request() {
        let base = ctx().with_request(RequestContext::from_ip(Ipv4Addr::new(10, 0, 0, 1).into()));
        let updated = base.for_resource(Resource::table("tenant-1", ["ns"], "other"));

        assert_eq!(updated.action, Action::Read);
        assert_eq!(updated.resource.name.as_deref(), Some("other"));
        assert_eq!(updated.request.source_ip, base.request.source_ip);
    }

    #[test]
    fn a_context_without_request_facts_has_no_address() {
        assert!(ctx().request.source_ip.is_none());
    }

    // ── Resource paths ────────────────────────────────────────────────────

    #[test]
    fn resource_path_includes_tenant_namespace_and_name() {
        let resource = Resource::table("tenant-1", ["ns1", "ns2"], "my_table");
        assert_eq!(resource.path(), "tenant-1/ns1/ns2/my_table");
    }

    #[test]
    fn namespace_and_catalog_paths_omit_the_missing_parts() {
        assert_eq!(Resource::namespace("t", ["a", "b"]).path(), "t/a/b");
        assert_eq!(Resource::catalog("t").path(), "t");
    }

    #[test]
    fn display_names_are_lowercase() {
        assert_eq!(ResourceType::Table.to_string(), "table");
        assert_eq!(ResourceType::View.to_string(), "view");
        assert_eq!(Action::Read.to_string(), "read");
        assert_eq!(Action::Manage.to_string(), "manage");
    }

    // ── Obligations ───────────────────────────────────────────────────────

    #[test]
    fn empty_obligations_are_empty() {
        assert!(Obligations::default().is_empty());
        assert!(Obligations::default().rows_unrestricted());
        assert_eq!(Obligations::default().describe(), "no restrictions");
    }

    #[test]
    fn a_row_filter_alone_makes_obligations_non_empty() {
        let obligations = Obligations {
            row_filters: vec![serde_json::json!({ "type": "eq", "term": "region", "value": "EU" })],
            ..Default::default()
        };
        assert!(!obligations.is_empty());
        assert!(!obligations.rows_unrestricted());
    }

    #[test]
    fn a_column_mask_alone_makes_obligations_non_empty() {
        let obligations = Obligations {
            column_masks: vec![crate::auth::Mask::columns(["ssn".to_string()])],
            ..Default::default()
        };
        assert!(!obligations.is_empty());
        // Rows are unrestricted even though a column is masked; the two are
        // independent, and conflating them would withhold credentials for a
        // column-only policy under a row-filter justification.
        assert!(obligations.rows_unrestricted());
    }

    /// `describe` reaches an error body, so it must not echo filter expressions:
    /// a filter embeds the values it compares against.
    #[test]
    fn describe_counts_filters_without_quoting_them() {
        let obligations = Obligations {
            row_filters: vec![
                serde_json::json!({ "type": "eq", "term": "region", "value": "EU" }),
                serde_json::json!({ "type": "eq", "term": "tier", "value": "gold" }),
            ],
            column_masks: vec![crate::auth::Mask::columns([
                "ssn".to_string(),
                "email".to_string(),
            ])],
        };

        let text = obligations.describe();
        assert!(text.contains("2 row filter(s)"), "{text}");
        assert!(!text.contains("region"), "filter expression leaked: {text}");
        assert!(!text.contains("EU"), "filter value leaked: {text}");

        // Column names are named, and in a stable order.
        assert!(text.contains("email, ssn"), "{text}");
    }
}

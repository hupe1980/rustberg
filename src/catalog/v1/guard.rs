//! The one place a catalog request is authorized.
//!
//! Every handler resolves the same three things before it acts: which tenant owns
//! the namespace, whether the caller may perform the action, and what obligations
//! the grant carries. Inline in each handler that is fifteen copies free to
//! drift: authorizing against the caller's own tenant instead of the recorded
//! owner, leaking existence through the status code, skipping the check for
//! listings entirely.
//!
//! # Ownership before authorization
//!
//! A resource must be *identified* before it can be authorized, and identifying a
//! table means learning which tenant owns the namespace holding it. That
//! ownership lookup is the authorization input — never the caller's own tenant,
//! which the caller controls and could therefore use to authorize itself against
//! a resource tree it invented.
//!
//! # Why a denial is usually a 404
//!
//! Ownership resolution necessarily precedes the policy decision, so a naive
//! handler answers `404` for a namespace that does not exist and `403` for one
//! that exists but belongs to someone else. That difference is an oracle: an
//! authenticated caller enumerates every other tenant's namespaces by reading
//! status codes, which is exactly what the authorization layer exists to prevent.
//!
//! The rule here removes the difference without making errors useless:
//!
//! | Caller can *see* the resource? | Action permitted? | Answer |
//! |---|---|---|
//! | — (does not exist) | — | `404` |
//! | no | no | `404` |
//! | yes | no | `403` |
//! | yes | yes | proceed |
//!
//! "Can see" means `Read` is permitted on the resource. So `404` always means
//! *you cannot see this*, which is equally true whether or not it exists, and
//! `403` only ever tells a caller something it already knew. A caller with no
//! grant in another tenant gets `404` either way, and the oracle is closed.
//!
//! The extra decision costs one more Cedar evaluation on the failure path only,
//! and evaluation is microseconds against an in-memory entity set.

use iceberg::{NamespaceIdent, TableIdent};

use super::ownership::owner_of;
use crate::app::AppState;
use crate::auth::Resource;
use crate::auth::{
    Action, AuthzContext, AuthzDecision, AuthzOutcome, Obligations, Principal, RequestContext,
};
use crate::catalog::Page;
use crate::error::{AppError, Result};
use crate::governance::Governance;
use crate::labels::Labels;

/// What a request is aimed at, for building the resource and the not-found error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// The namespace itself.
    Namespace,
    /// A table inside the namespace.
    Table(&'a str),
    /// A view inside the namespace.
    View(&'a str),
}

impl<'a> Target<'a> {
    fn resource(&self, owner: &str, namespace: &NamespaceIdent) -> Resource {
        let parts = namespace.to_vec();
        match self {
            Target::Namespace => Resource::namespace(owner, parts),
            Target::Table(name) => Resource::table(owner, parts, *name),
            Target::View(name) => Resource::view(owner, parts, *name),
        }
    }

    /// The 404 to answer with when the caller cannot see this resource.
    ///
    /// Matched to the resource kind so a client's error handling still works: an
    /// Iceberg client distinguishes `NoSuchTableException` from
    /// `NoSuchNamespaceException` and retries differently.
    fn not_found(&self, namespace: &NamespaceIdent) -> AppError {
        let ns = namespace.join(".");
        match self {
            Target::Namespace => AppError::NoSuchNamespace(ns),
            Target::Table(name) => AppError::NoSuchTable(format!("{ns}.{name}")),
            Target::View(name) => AppError::NoSuchView(format!("{ns}.{name}")),
        }
    }
}

/// An authorized request, and what the grant is qualified by.
#[derive(Debug, Clone)]
pub struct Authorized {
    /// Tenant that owns the namespace, as recorded in its properties.
    pub owner: String,
    /// Restrictions the matching policies attached to the grant, with every
    /// `@mask_label` already resolved against [`labels`](Self::labels).
    pub obligations: Obligations,
    /// The table's labels, read once for the decision and reused by the
    /// response. Empty for anything but an existing table.
    pub labels: Labels,
    /// The context the decision was made from, reusable for a follow-up question.
    ///
    /// Handlers use this to ask a *second* question without rebuilding the entity
    /// set — most importantly "may this caller also write?", which decides whether
    /// a vended credential is read-only.
    context: AuthzContext,
}

impl Authorized {
    /// The resource this request was authorized against, spelled as every audit
    /// record about it spells it.
    ///
    /// Exposed so a record written *outside* the guard — the credential a
    /// `loadTable` vended, the signature a `/sign` minted — names the resource
    /// the same way the decision above it did. Two spellings of one table make
    /// the trail unjoinable exactly where the join matters.
    pub fn resource_path(&self) -> String {
        self.context.resource.path()
    }

    /// What `subject` would be granted on the resource this caller was just
    /// authorized for — the same authorizer, the same entities, no request
    /// context (no source address; the current UTC hour).
    ///
    /// Not recorded: the subject asked nothing. What *is* recorded is the
    /// caller's own authorization, which is what made asking legitimate.
    pub async fn what_if(&self, state: &AppState, subject: Principal) -> AuthzOutcome {
        let context = AuthzContext::new(
            subject,
            self.context.resource.clone(),
            self.context.action.clone(),
        );
        let mut outcome = state.authorizer.decide(&context).await;
        outcome.obligations.settle_labels(&self.labels);
        outcome
    }

    /// Who the caller is.
    pub fn principal(&self) -> &Principal {
        &self.context.principal
    }

    /// The request facts, for a record written outside the guard.
    pub fn request(&self) -> &RequestContext {
        &self.context.request
    }

    /// Whether `action` is also permitted on the same resource, recorded either
    /// way.
    ///
    /// # Why this records when [`Authorizer::permits`] does not
    ///
    /// `permits` answers a question the *server* asks on its own behalf — should
    /// this row appear in a page, is this resource visible enough that a denial
    /// can say `403` instead of `404`. Nothing the caller receives gets wider
    /// either way, and one record per row scanned would bury the rest.
    ///
    /// This widens the grant: its answer decides whether a vended credential
    /// carries `s3:PutObject` and whether a signature covers a `DeleteObjects`.
    /// Unrecorded, the trail holds a permitted `Read` of a table and no evidence
    /// of the credential that could overwrite it, so *who could have written
    /// this file* has no answer in it.
    ///
    /// # Errors
    ///
    /// [`AppError::ServiceUnavailable`] when a permitted mutation could not be
    /// recorded and the auditor fails closed.
    ///
    /// [`Authorizer::permits`]: crate::auth::Authorizer::permits
    pub async fn also_permits(&self, state: &AppState, action: Action) -> Result<bool> {
        let context = self.context.for_action(action);
        let outcome = state.authorizer.decide(&context).await;
        let allowed = outcome.is_allowed();
        record_decision(state, &context, &outcome)?;
        Ok(allowed)
    }
}

/// Resolves ownership and authorizes `action` on `target` within `namespace`.
///
/// This is the entry point every handler uses. See the module docs for why a
/// denial is usually reported as `404`.
///
/// # Errors
///
/// - The target's not-found error when the namespace does not exist, records no
///   owner, or the caller cannot see the resource.
/// - [`AppError::Forbidden`] when the caller can see the resource but may not
///   perform this action on it.
pub async fn authorize(
    state: &AppState,
    principal: &Principal,
    request: &RequestContext,
    namespace: &NamespaceIdent,
    target: Target<'_>,
    action: Action,
) -> Result<Authorized> {
    // The labels and grants are read beside the owner rather than after it: two
    // lookups in the time of one, on the path of every request. Policy reads
    // them — object labels are the table's Cedar tags, field labels resolve
    // `@mask_label`, and a grant is `context.grant`.
    let governance = async {
        match target {
            Target::Table(name) => {
                let table = TableIdent::new(namespace.clone(), name.to_string());
                Ok(state.catalog.table_governance(&table).await?)
            }
            _ => Ok(Governance::default()),
        }
    };
    let (owner, governance) = tokio::try_join!(resolve_owner(state, namespace), governance)?;
    let owner = match owner {
        Some(owner) => owner,
        // Creating in a namespace that does not exist is told so; anything
        // else answers as the target that is not there — which is how a client
        // finds a metadata table (`ns.tbl.files`) by falling back. A namespace
        // the caller may not see answers the same way below, so the two stay
        // indistinguishable. A backend *failure* is not this case — see
        // `resolve_owner`.
        None if action == Action::Create && !matches!(target, Target::Namespace) => {
            return Err(AppError::NoSuchNamespace(namespace.join(".")));
        }
        None => return Err(target.not_found(namespace)),
    };

    let mut request = request.clone();
    request.grant = None;
    if principal.tenant_id() == owner {
        request.grant = governance
            .active_grant(principal, request.purpose.as_deref(), chrono::Utc::now())
            .map(|grant| grant.id.clone());
    }
    let labels = governance.labels;

    let context = AuthzContext::new(
        principal.clone(),
        target
            .resource(&owner, namespace)
            .with_tags(labels.object_labels.clone()),
        action.clone(),
    )
    .with_request(request.clone());

    let mut outcome = state.authorizer.decide(&context).await;
    outcome.obligations.settle_labels(&labels);
    let allowed = outcome.is_allowed();

    record_decision(state, &context, &outcome)?;

    if !allowed {
        // Does the caller have any visibility at all? If not, saying "forbidden"
        // would confirm the resource exists.
        //
        // When the denied action *is* `Read` the answer is already known, and
        // short-circuiting to "visible" here would reopen the oracle for the
        // most common request of all.
        let visible = if action == Action::Read {
            false
        } else {
            state
                .authorizer
                .permits(&context.for_action(Action::Read))
                .await
        };

        if visible {
            return Err(AppError::Forbidden(format!(
                "Not permitted to {action} {}",
                describe(&target, namespace)
            )));
        }

        // Not visible. Creating inside a namespace the caller cannot see either
        // answers as a namespace that does not exist does above, so its
        // existence is not revealed.
        if action == Action::Create && !matches!(target, Target::Namespace) {
            let namespace_visible = state
                .authorizer
                .permits(
                    &AuthzContext::new(
                        principal.clone(),
                        Target::Namespace.resource(&owner, namespace),
                        Action::Read,
                    )
                    .with_request(request.clone()),
                )
                .await;
            if !namespace_visible {
                return Err(AppError::NoSuchNamespace(namespace.join(".")));
            }
        }
        return Err(target.not_found(namespace));
    }

    Ok(Authorized {
        owner,
        obligations: outcome.obligations,
        labels,
        context,
    })
}

/// Authorizes a rename and answers the tenant both names belong to.
///
/// `Update` on the source and `Create` on the destination: a rename takes a
/// name away and claims another. Not `Delete`, so a writer that may not drop can
/// still swap in the table it just built.
///
/// # A rename can also change who may read
///
/// Policies name a table by its path, so a new path can put it under other
/// policies. Two renames do that, and need `Manage` on the source as well:
///
/// - one into another namespace, where different people may read;
/// - one after which the *caller* may read what it may not read now, or reads
///   it with other restrictions. That is a filtered writer renaming its way out
///   of its filter.
///
/// # Errors
///
/// As [`authorize`] for either name; [`AppError::Forbidden`] when `Manage` is
/// needed and missing, or when the names belong to different tenants — the
/// result would sit in one tenant's namespace with its files under another's
/// prefix.
pub async fn authorize_rename(
    state: &AppState,
    principal: &Principal,
    request: &RequestContext,
    from: (&NamespaceIdent, Target<'_>),
    to: (&NamespaceIdent, Target<'_>),
) -> Result<String> {
    let source = authorize(state, principal, request, from.0, from.1, Action::Update).await?;
    let destination = authorize(state, principal, request, to.0, to.1, Action::Create).await?;
    if source.owner != destination.owner {
        return Err(AppError::Forbidden(format!(
            "Cannot move {} into a namespace of another tenant.",
            describe(&from.1, from.0)
        )));
    }

    let reads_alike = async {
        let here = source.context.for_action(Action::Read);
        // What moves keeps its labels and its grants; only the path is new.
        let mut there = here.clone();
        there.resource =
            to.1.resource(&destination.owner, to.0)
                .with_tags(source.labels.object_labels.clone());
        let mut after = state.authorizer.decide(&there).await;
        if !after.is_allowed() {
            return true;
        }
        let mut before = state.authorizer.decide(&here).await;
        before.obligations.settle_labels(&source.labels);
        after.obligations.settle_labels(&source.labels);
        before.is_allowed() && before.obligations == after.obligations
    };
    if (from.0 != to.0 || !reads_alike.await) && !source.also_permits(state, Action::Manage).await?
    {
        return Err(AppError::Forbidden(format!(
            "Renaming {} to {} changes which policies govern it, so it needs 'Manage' on it \
             as well.",
            describe(&from.1, from.0),
            describe(&to.1, to.0)
        )));
    }
    Ok(source.owner)
}

/// Writes the audit record for one decision.
///
/// # What fails closed
///
/// A *permitted mutation*, and only that: an unrecorded change to the catalog is
/// exactly the event the audit exists to capture, so losing the record and
/// keeping the change is the one outcome a governance product cannot offer.
///
/// The two exclusions are different arguments. Reads and listings degrade
/// because refusing them when a disk fills turns an observability problem into
/// an outage, and a lost read record is not a lost change. A *denied* mutation
/// degrades because it changed nothing: there is no unrecorded change to refuse,
/// and `503` would answer a policy question with an availability one — telling a
/// caller to retry when what it needs is a permit.
///
/// # Errors
///
/// Returns [`AppError::ServiceUnavailable`] when a permitted mutating request
/// could not be recorded and the auditor is configured to fail closed.
pub(super) fn record_decision(
    state: &AppState,
    context: &AuthzContext,
    outcome: &AuthzOutcome,
) -> Result<()> {
    // Read off the context rather than passed alongside it: separate parameters
    // make it possible to record one context's provenance against another's
    // principal.
    let action = &context.action;
    let event = crate::auth::AuditEvent::decision(
        // The Cedar spelling, so a record joins to the policy file that
        // produced it. See `Action::cedar_name`.
        action.cedar_name(),
        &context.resource.resource_type.to_string(),
        &context.resource.path(),
        outcome.is_allowed(),
    )
    .with_principal(&context.principal)
    .with_tenant_id(context.principal.tenant_id())
    .with_optional_client_ip(context.request.source_ip)
    .with_optional_request_id(context.request.request_id.as_deref())
    .with_optional_client_request_id(context.request.client_request_id.as_deref())
    // How the request said it got here. Recorded, never consulted: see
    // `RequestContext::referenced_by`.
    .with_referenced_by(&context.request.referenced_by)
    .with_purpose(context.request.purpose.as_deref())
    .with_user_agent(context.request.user_agent.as_deref())
    // Policy saw a grant only on `Read`, so only a `Read` names one.
    .with_grant(
        context
            .request
            .grant
            .as_deref()
            .filter(|_| *action == Action::Read),
    )
    // Which rule decided, and which policy set it came from. Without these the
    // record says what happened but never why, which is the half an operator
    // actually needs.
    .with_policy_provenance(
        &outcome.matched_policies,
        state.authorizer.policy_set_version(),
    );

    if is_mutating(action) && outcome.is_allowed() {
        state.auditor.record(&event).map_err(|_| {
            AppError::ServiceUnavailable(
                "The audit trail is unavailable, so this change was not made.".to_string(),
            )
        })
    } else {
        state.auditor.record_lossy(&event);
        Ok(())
    }
}

/// Whether an action changes catalog state.
const fn is_mutating(action: &Action) -> bool {
    match action {
        Action::Create | Action::Update | Action::Delete | Action::Manage => true,
        Action::Read | Action::List => false,
    }
}

/// Authorizes an operation on the catalog root, where there is no namespace to own.
///
/// Only `listNamespaces` needs this. The root is the caller's own tenant, which is
/// sound here precisely because nothing is being addressed: the decision is "may
/// you enumerate your own catalog", and each candidate namespace is then
/// authorized individually against *its* recorded owner.
///
/// # Errors
///
/// Returns [`AppError::Forbidden`] when no policy permits the action.
pub async fn authorize_catalog(
    state: &AppState,
    principal: &Principal,
    request: &RequestContext,
    action: Action,
) -> Result<AuthzContext> {
    let context = AuthzContext::new(
        principal.clone(),
        Resource::catalog(principal.tenant_id()),
        action,
    )
    .with_request(request.clone());

    authorize_context(state, context).await
}

/// Authorizes a resource that has no recorded owner yet.
///
/// Only `createNamespace` needs this: the namespace does not exist, so there is
/// nothing to look up, and the caller is asking to create it in its own tenant.
/// The decision is recorded like any other.
///
/// # Errors
///
/// Returns [`AppError::Forbidden`] when no policy permits the action, or
/// [`AppError::ServiceUnavailable`] when the decision could not be recorded.
pub async fn authorize_new(
    state: &AppState,
    principal: &Principal,
    request: &RequestContext,
    resource: Resource,
    action: Action,
) -> Result<AuthzContext> {
    let context =
        AuthzContext::new(principal.clone(), resource, action).with_request(request.clone());
    authorize_context(state, context).await
}

/// Authorizes `action` on the policy set.
///
/// One policy set governs every tenant, so it belongs to one of them: the
/// operator's, which is the deployment's default tenant. A caller of any other
/// tenant is refused before policy is asked — whoever may change the rules may
/// change everybody's, and a permit that merely forgot to compare tenants must
/// not grant that.
///
/// # Errors
///
/// [`AppError::Forbidden`] for a caller of another tenant or without a permit;
/// [`AppError::ServiceUnavailable`] when the decision could not be recorded.
pub async fn authorize_policy_set(
    state: &AppState,
    principal: &Principal,
    request: &RequestContext,
    action: Action,
) -> Result<()> {
    let operator = state.default_tenant_id();
    let context = AuthzContext::new(principal.clone(), Resource::policy_set(operator), action)
        .with_request(request.clone());

    // An authorizer that evaluates no policy has no rules to protect.
    let evaluates_policy = state.authorizer.policy_set_version().is_some();
    if evaluates_policy && principal.tenant_id() != operator {
        let reason = "The policy set governs every tenant, so only the operator's tenant may \
                      read or change it.";
        record_decision(state, &context, &AuthzOutcome::deny(reason))?;
        return Err(AppError::Forbidden(reason.to_string()));
    }

    authorize_context(state, context).await.map(|_| ())
}

/// Decides a prepared context, records it, and reports a denial as `403`.
///
/// Used where there is no resource to hide: the caller named its own tenant, so
/// a denial reveals nothing it did not already supply.
async fn authorize_context(state: &AppState, context: AuthzContext) -> Result<AuthzContext> {
    let outcome = state.authorizer.decide(&context).await;

    record_decision(state, &context, &outcome)?;

    match outcome.decision {
        AuthzDecision::Allow => Ok(context),
        AuthzDecision::Deny(reason) => Err(AppError::Forbidden(reason)),
    }
}

/// Reads the recorded owner of `namespace`, or `None` if it is unusable.
///
/// `None` covers both "does not exist" and "exists but records no owner". The
/// second is not an internal error to report to the caller: an unowned namespace
/// cannot be attributed to any tenant, so no policy can decide it, and treating
/// it as the caller's own would let any tenant adopt it. It is logged, because it
/// means something wrote a namespace outside the normal path.
///
/// # A backend failure is not an absence
///
/// Flattening a store error into `None` — `get_namespace(…).await.ok()?` — makes
/// this module's table report it as `404`, on the path of *every* authorized
/// request. During an outage a client is told the namespace does not exist,
/// which is indistinguishable from someone having dropped it; a retry succeeds,
/// so the symptom is tables that come and go.
///
/// Propagating reveals nothing: a store failure is the same failure for every
/// caller, permitted or not, so it is not an oracle. Only `NamespaceNotFound`
/// means "no".
///
/// # Errors
///
/// Whatever the catalog returned, other than a genuine miss.
pub(crate) async fn resolve_owner(
    state: &AppState,
    namespace: &NamespaceIdent,
) -> Result<Option<String>> {
    let ns = match state.catalog.get_namespace(namespace).await {
        Ok(ns) => ns,
        Err(e) if e.kind() == iceberg::ErrorKind::NamespaceNotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };

    match owner_of(ns.properties()) {
        Some(owner) => Ok(Some(owner.to_string())),
        None => {
            tracing::warn!(
                namespace = %namespace.join("."),
                "Namespace records no owning tenant; treating it as invisible"
            );
            Ok(None)
        }
    }
}

/// Whether a caller may see a resource, for filtering a listing.
///
/// Listing asks this once per candidate. It is a plain `Read` decision with no
/// audit record: a row omitted from a page is not a denied request, and auditing
/// every filtered row would bury real denials under listing noise.
///
/// `labels` are the table's, from [`labelled`]: policy may depend on them, and a
/// listing has to agree with a load.
pub async fn can_see(
    state: &AppState,
    principal: &Principal,
    request: &RequestContext,
    owner: &str,
    namespace: &NamespaceIdent,
    target: Target<'_>,
    labels: &Labels,
) -> bool {
    let resource = target
        .resource(owner, namespace)
        .with_tags(labels.object_labels.clone());
    let context =
        AuthzContext::new(principal.clone(), resource, Action::Read).with_request(request.clone());

    state.authorizer.permits(&context).await
}

/// Puts each table of a page beside its labels, read in one round trip.
///
/// # Errors
///
/// Whatever the catalog returned. A table whose labels are unknown cannot be
/// decided, so the listing fails rather than shows or hides it on a guess.
pub async fn labelled(
    state: &AppState,
    namespace: &NamespaceIdent,
    page: Page<TableIdent>,
) -> Result<Page<(TableIdent, Labels)>> {
    let names = (page.entries.iter())
        .map(|entry| entry.item.name().to_string())
        .collect();
    let mut labels = state.catalog.table_labels(namespace, names).await?;
    Ok(page.map(|table| {
        let labels = labels.remove(table.name()).unwrap_or_default();
        (table, labels)
    }))
}

/// Human-readable name of the target, for an error message.
fn describe(target: &Target<'_>, namespace: &NamespaceIdent) -> String {
    let ns = namespace.join(".");
    match target {
        Target::Namespace => format!("namespace '{ns}'"),
        Target::Table(name) => format!("table '{ns}.{name}'"),
        Target::View(name) => format!("view '{ns}.{name}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::ResourceType;

    fn ns(parts: &[&str]) -> NamespaceIdent {
        NamespaceIdent::from_vec(parts.iter().map(|s| s.to_string()).collect()).unwrap()
    }

    #[test]
    fn not_found_matches_the_resource_kind() {
        let namespace = ns(&["analytics", "web"]);

        // Iceberg clients branch on the exception type, so a table miss must not
        // be reported as a namespace miss.
        assert!(matches!(
            Target::Namespace.not_found(&namespace),
            AppError::NoSuchNamespace(_)
        ));
        assert!(matches!(
            Target::Table("events").not_found(&namespace),
            AppError::NoSuchTable(_)
        ));
        assert!(matches!(
            Target::View("summary").not_found(&namespace),
            AppError::NoSuchView(_)
        ));
    }

    #[test]
    fn not_found_names_the_full_path() {
        let namespace = ns(&["analytics", "web"]);
        let err = Target::Table("events").not_found(&namespace);
        assert_eq!(
            err.to_string(),
            "Table does not exist: analytics.web.events"
        );
    }

    #[test]
    fn resource_carries_the_recorded_owner_not_the_caller() {
        let namespace = ns(&["analytics"]);
        let resource = Target::Table("events").resource("acme", &namespace);

        assert_eq!(resource.tenant_id, "acme");
        assert_eq!(resource.resource_type, ResourceType::Table);
        assert_eq!(resource.name.as_deref(), Some("events"));
        assert_eq!(
            resource.namespace.as_deref(),
            Some(&["analytics".to_string()][..])
        );
    }

    #[test]
    fn view_target_builds_a_view_resource() {
        // A view authorized as a table would be matched by table-scoped policies,
        // which is a silent widening.
        let resource = Target::View("summary").resource("acme", &ns(&["analytics"]));
        assert_eq!(resource.resource_type, ResourceType::View);
    }

    #[test]
    fn describe_is_readable() {
        let namespace = ns(&["analytics", "web"]);
        assert_eq!(
            describe(&Target::Table("events"), &namespace),
            "table 'analytics.web.events'"
        );
        assert_eq!(
            describe(&Target::Namespace, &namespace),
            "namespace 'analytics.web'"
        );
    }
}

//! Access requests and the grants they become.
//!
//! ```text
//! POST /management/v1/namespaces/{ns}/tables/{t}/grants              ask      (anyone)
//! GET  /management/v1/namespaces/{ns}/tables/{t}/grants              list     (Manage)
//! POST /management/v1/namespaces/{ns}/tables/{t}/grants/{id}/approve decide   (Manage)
//! POST …/grants/{id}/deny · …/grants/{id}/revoke                      decide   (Manage)
//! GET  /management/v1/grants                                         inbox
//! ```
//!
//! # Asking reveals nothing
//!
//! A caller asks for a table it cannot see, so asking must not tell it whether
//! the table exists. A request for a missing table, or one in another tenant,
//! answers `202` with a fresh id exactly as a real one does, and nothing is
//! stored. The requester learns the answer one way only: an owner approves and
//! the grant appears under `mine`. Pending and denied requests are not shown to
//! the requester, because showing them would show which names are real.
//!
//! # Deciding is owning
//!
//! An owner is whoever policy grants `Manage` on the table: an operator names
//! owners per namespace subtree with one permit. Nobody approves their own
//! request, whatever policy allows — approval is a second person or it is not
//! approval. An owner may deny or revoke its own: that only gives access up.

use std::collections::HashMap;

use axum::Json as AxumJson;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{Duration, Utc};
use iceberg::{ErrorKind, TableIdent};
use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::auth::{
    Action, AuditEvent, AuthenticatedPrincipal, AuthzContext, Principal, RequestContext,
    RequestFacts, Resource,
};
use crate::catalog::v1::extract::{Json, TablePath};
use crate::catalog::v1::guard::{self, Target};
use crate::error::{AppError, Result};
use crate::governance::{Grant, GrantState, MAX_GRANTS, MAX_NOTE_LEN};

/// `POST …/grants`: what the requester asks for.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AccessRequest {
    /// A purpose the caller's credential attests.
    pub purpose: String,
    /// How long, in days; at most `[grants] max_days`.
    pub days: u32,
    /// Why, for the owner.
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST …/grants/{id}/{approve|deny|revoke}`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Decision {
    /// For an approval: a shorter term than was asked for.
    #[serde(default)]
    pub days: Option<u32>,
    /// Why, for the requester and the trail.
    #[serde(default)]
    pub note: Option<String>,
}

/// What an ask answers, whether or not the table exists.
#[derive(Debug, Serialize)]
pub struct Asked {
    id: String,
    state: GrantState,
}

/// A grant with the table it is on.
#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct TableGrant {
    namespace: Vec<String>,
    table: String,
    #[serde(flatten)]
    grant: Grant,
}

/// `GET /management/v1/grants`.
#[derive(Debug, Serialize)]
pub struct Inbox {
    /// Pending requests and active grants on tables the caller owns.
    review: Vec<TableGrant>,
    /// The caller's own approved grants.
    mine: Vec<TableGrant>,
}

/// `POST …/grants`: asks for `Read` on a table.
///
/// # Errors
///
/// `400` for a purpose the credential does not attest, a term outside
/// `1..=max_days`, or an overlong reason. Never anything that depends on the
/// table.
pub async fn ask(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    TablePath(table): TablePath,
    Json(ask): Json<AccessRequest>,
) -> Result<(StatusCode, AxumJson<Asked>)> {
    if !principal.purposes().contains(&ask.purpose) {
        return Err(AppError::BadRequest(format!(
            "Your credential does not attest the purpose '{}'. A grant holds only for a \
             purpose the request carries, so ask for one of: {}.",
            ask.purpose,
            list_or_none(principal.purposes().iter())
        )));
    }
    if !(1..=state.grant_max_days).contains(&ask.days) {
        return Err(AppError::BadRequest(format!(
            "Ask for between 1 and {} days.",
            state.grant_max_days
        )));
    }
    let reason = note(ask.reason)?;

    let grant = Grant::request(&principal, &ask.purpose, ask.days, reason);
    let id = grant.id.clone();
    let owner = guard::resolve_owner(&state, table.namespace()).await?;
    let path = table_path(owner.as_deref().unwrap_or(principal.tenant_id()), &table);
    let stored = match owner {
        Some(owner) if owner == principal.tenant_id() => {
            let purpose = grant.purpose.clone();
            let kept = state
                .catalog
                .update_governance(
                    &table,
                    Box::new(move |g| {
                        g.prune(Utc::now());
                        // Asking again for the same purpose replaces the open
                        // request rather than stacking a second one.
                        g.grants.retain(|other| {
                            !(other.state == GrantState::Pending
                                && other.purpose == grant.purpose
                                && other.principal == grant.principal)
                        });
                        if g.grants.len() >= MAX_GRANTS {
                            return Err(iceberg::Error::new(
                                ErrorKind::CatalogCommitConflicts,
                                "too many grants",
                            ));
                        }
                        g.grants.push(grant);
                        Ok(())
                    }),
                )
                .await;
            match kept {
                Ok(_) => {
                    if let Some(events) = &state.events {
                        events.access_requested(
                            crate::events::TableChange {
                                kind: "accessRequested",
                                tenant: &owner,
                                namespace: table.namespace().as_ref(),
                                name: table.name(),
                                metadata_location: None,
                            },
                            &id,
                            &purpose,
                        );
                    }
                    true
                }
                // Gone between the lookup and the write, or full: the caller
                // is told nothing either way.
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TableNotFound | ErrorKind::CatalogCommitConflicts
                    ) =>
                {
                    false
                }
                // A catalog this one fronts keeps no grants. Saying so would
                // say the namespace is there; its operator is told instead.
                Err(e) if e.kind() == ErrorKind::FeatureUnsupported => {
                    tracing::warn!(
                        table = %path,
                        "An access request was not kept: the catalog holding the table stores no grants"
                    );
                    false
                }
                Err(e) => return Err(e.into()),
            }
        }
        _ => false,
    };

    let kept = stored.then_some(id.as_str());
    state
        .auditor
        .record_lossy(&event("request", &path, kept, &principal, &request));

    Ok((
        StatusCode::ACCEPTED,
        AxumJson(Asked {
            id,
            state: GrantState::Pending,
        }),
    ))
}

/// `GET …/grants`: every request and grant on one table, for its owners.
///
/// # Errors
///
/// The table's `404`/`403` without `Manage` on it.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    TablePath(table): TablePath,
) -> Result<AxumJson<Vec<Grant>>> {
    guard::authorize(
        &state,
        &principal,
        &request,
        table.namespace(),
        Target::Table(table.name()),
        Action::Manage,
    )
    .await?;
    let mut grants = state.catalog.table_governance(&table).await?.grants;
    grants.sort_by_key(|g| std::cmp::Reverse(g.requested_at));
    Ok(AxumJson(grants))
}

/// `POST …/grants/{id}/approve`.
///
/// # Errors
///
/// As [`decide`].
pub async fn approve(
    state: State<AppState>,
    principal: AuthenticatedPrincipal,
    request: RequestFacts,
    table: TablePath,
    path: Path<HashMap<String, String>>,
    body: Json<Decision>,
) -> Result<AxumJson<Grant>> {
    decide(state, principal, request, table, path, body, Verb::Approve).await
}

/// `POST …/grants/{id}/deny`.
///
/// # Errors
///
/// As [`decide`].
pub async fn deny(
    state: State<AppState>,
    principal: AuthenticatedPrincipal,
    request: RequestFacts,
    table: TablePath,
    path: Path<HashMap<String, String>>,
    body: Json<Decision>,
) -> Result<AxumJson<Grant>> {
    decide(state, principal, request, table, path, body, Verb::Deny).await
}

/// `POST …/grants/{id}/revoke`.
///
/// # Errors
///
/// As [`decide`].
pub async fn revoke(
    state: State<AppState>,
    principal: AuthenticatedPrincipal,
    request: RequestFacts,
    table: TablePath,
    path: Path<HashMap<String, String>>,
    body: Json<Decision>,
) -> Result<AxumJson<Grant>> {
    decide(state, principal, request, table, path, body, Verb::Revoke).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Approve,
    Deny,
    Revoke,
}

impl Verb {
    const fn name(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Revoke => "revoke",
        }
    }

    const fn past(self) -> &'static str {
        match self {
            Self::Approve => "approved",
            Self::Deny => "denied",
            Self::Revoke => "revoked",
        }
    }

    /// The state a grant must be in for this verb, and the state it leaves.
    const fn transition(self) -> (GrantState, GrantState) {
        match self {
            Self::Approve => (GrantState::Pending, GrantState::Approved),
            Self::Deny => (GrantState::Pending, GrantState::Denied),
            Self::Revoke => (GrantState::Approved, GrantState::Revoked),
        }
    }
}

/// Approves, denies or revokes one grant.
///
/// # Errors
///
/// - The table's `404`/`403` without `Manage` on it; `404` for an unknown id.
/// - `403` for approving one's own request.
/// - `409` when the grant is no longer in the state the verb needs.
/// - `400` for a longer term than was asked or allowed, or an overlong note.
/// - `503` when an approval or revocation cannot be recorded; nothing changes.
async fn decide(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    TablePath(table): TablePath,
    Path(params): Path<HashMap<String, String>>,
    body: Json<Decision>,
    verb: Verb,
) -> Result<AxumJson<Grant>> {
    let Json(decision) = body;
    let id = params.get("grant").cloned().unwrap_or_default();
    let authorized = guard::authorize(
        &state,
        &principal,
        &request,
        table.namespace(),
        Target::Table(table.name()),
        Action::Manage,
    )
    .await?;

    let current = state
        .catalog
        .table_governance(&table)
        .await?
        .grants
        .into_iter()
        .find(|g| g.id == id)
        .ok_or_else(|| AppError::NoSuchGrant(format!("No grant {id} on {table}.")))?;
    if verb == Verb::Approve && current.principal.is(&principal) {
        return Err(AppError::Forbidden(
            "You cannot approve your own request; another owner of the table must.".to_string(),
        ));
    }
    let days = match (verb, decision.days) {
        (Verb::Approve, Some(days)) if days == 0 || days > current.days => {
            return Err(AppError::BadRequest(format!(
                "Approve for between 1 and {} days, the term that was asked for.",
                current.days
            )));
        }
        (Verb::Approve, days) => days.unwrap_or(current.days).min(state.grant_max_days),
        (_, Some(_)) => {
            return Err(AppError::BadRequest(
                "Only an approval takes a term.".to_string(),
            ));
        }
        _ => 0,
    };
    let note = note(decision.note)?;

    let (from, to) = verb.transition();
    let not_open = move |state: GrantState| {
        let state = format!("{state:?}").to_lowercase();
        format!("The grant is {state}, so it cannot be {}.", verb.past())
    };
    if current.state != from || (verb == Verb::Revoke && !current.is_active(Utc::now())) {
        return Err(AppError::CommitConflict(not_open(current.state)));
    }

    let event = event(
        verb.name(),
        &authorized.resource_path(),
        Some(&id),
        &principal,
        &request,
    );
    if verb == Verb::Deny {
        state.auditor.record_lossy(&event);
    } else {
        // Access changes, so an unrecorded one must not happen: the record
        // comes first. If the edit then loses to another one, the trail
        // reports an attempt too many rather than a change too few.
        state.auditor.record(&event).map_err(|_| {
            AppError::ServiceUnavailable(
                "The audit trail is unavailable, so the grant was not changed.".to_string(),
            )
        })?;
    }

    let decider = principal.id().to_string();
    let wanted = id.clone();
    let edited = state
        .catalog
        .update_governance(
            &table,
            Box::new(move |g| {
                let now = Utc::now();
                let grant = g
                    .grants
                    .iter_mut()
                    .find(|grant| grant.id == wanted)
                    .ok_or_else(|| iceberg::Error::new(ErrorKind::TableNotFound, "grant gone"))?;
                if grant.state != from || (verb == Verb::Revoke && !grant.is_active(now)) {
                    return Err(iceberg::Error::new(
                        ErrorKind::CatalogCommitConflicts,
                        not_open(grant.state),
                    ));
                }
                grant.state = to;
                grant.decided_by = Some(decider);
                grant.decided_at = Some(now);
                grant.note = note;
                if verb == Verb::Approve {
                    grant.days = days;
                    grant.expires_at = Some(now + Duration::days(i64::from(days)));
                }
                Ok(())
            }),
        )
        .await
        .map_err(|e| match e.kind() {
            ErrorKind::CatalogCommitConflicts => AppError::CommitConflict(e.message().to_string()),
            _ => e.into(),
        })?;
    let grant = edited
        .grants
        .into_iter()
        .find(|g| g.id == id)
        .ok_or_else(|| AppError::Internal("grant vanished after its edit".to_string()))?;

    Ok(AxumJson(grant))
}

/// `GET /management/v1/grants`: what the caller has to review, and what it has
/// been granted.
///
/// # Errors
///
/// A store failure.
pub async fn inbox(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
) -> Result<AxumJson<Inbox>> {
    let now = Utc::now();
    let mut review = Vec::new();
    let mut mine = Vec::new();
    for (table, governance) in state.catalog.governed_tables().await? {
        let Some(owner) = guard::resolve_owner(&state, table.namespace()).await? else {
            continue;
        };
        if owner != principal.tenant_id() {
            continue;
        }
        let owns = owns(
            &state,
            &principal,
            &request,
            &owner,
            &table,
            &governance.labels,
        )
        .await;
        for grant in governance.grants {
            let entry = |grant| TableGrant {
                namespace: table.namespace().as_ref().clone(),
                table: table.name().to_string(),
                grant,
            };
            if grant.principal.is(&principal) && grant.state == GrantState::Approved {
                mine.push(entry(grant.clone()));
            }
            let open = grant.state == GrantState::Pending || grant.is_active(now);
            if owns && open {
                review.push(entry(grant));
            }
        }
    }
    // Pending first, oldest first: the queue an owner works through.
    review.sort_by_key(|e| (e.grant.state != GrantState::Pending, e.grant.requested_at));
    mine.sort_by_key(|e| std::cmp::Reverse(e.grant.expires_at));
    Ok(AxumJson(Inbox { review, mine }))
}

/// Whether `principal` may decide requests on `table`. Unrecorded: the server
/// asks it on the caller's behalf to fill a list, as a listing does.
async fn owns(
    state: &AppState,
    principal: &Principal,
    request: &RequestContext,
    owner: &str,
    table: &TableIdent,
    labels: &crate::labels::Labels,
) -> bool {
    let resource = Resource::table(owner, table.namespace().to_vec(), table.name())
        .with_tags(labels.object_labels.clone());
    state
        .authorizer
        .permits(
            &AuthzContext::new(principal.clone(), resource, Action::Manage)
                .with_request(request.clone()),
        )
        .await
}

/// A table as every other audit record spells it.
fn table_path(owner: &str, table: &TableIdent) -> String {
    Resource::table(owner, table.namespace().to_vec(), table.name()).path()
}

/// The record of one step in a grant's life.
fn event(
    verb: &str,
    table: &str,
    id: Option<&str>,
    principal: &Principal,
    request: &RequestContext,
) -> AuditEvent {
    AuditEvent::grant(verb, table, id)
        .with_principal(principal)
        .with_tenant_id(principal.tenant_id())
        .with_optional_client_ip(request.source_ip)
        .with_optional_request_id(request.request_id.as_deref())
        .with_optional_client_request_id(request.client_request_id.as_deref())
}

fn note(text: Option<String>) -> Result<Option<String>> {
    let Some(text) = text.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if text.len() > MAX_NOTE_LEN || text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(AppError::BadRequest(format!(
            "Keep a reason or note under {MAX_NOTE_LEN} bytes, without control characters."
        )));
    }
    Ok(Some(text))
}

fn list_or_none<'a>(items: impl Iterator<Item = &'a String>) -> String {
    let items: Vec<&str> = items.map(String::as_str).collect();
    if items.is_empty() {
        "none — your credential attests no purpose".to_string()
    } else {
        items.join(", ")
    }
}

//! What a table carries beside its metadata: its labels and its grants.
//!
//! Both are read before every decision on the table and neither is table
//! metadata, so they live on the catalog's own record of the table — one read
//! for the guard, one atomic edit for a writer. A table dropped and recreated
//! under the same name starts with neither; a rename keeps both.
//!
//! # A grant is data a policy reads
//!
//! A data owner approves *this principal, this table, this purpose, until this
//! day*. Compiled into a Cedar `permit`, that grant would carry no annotations,
//! and an unannotated permit voids every mask. So it stays data: the guard puts
//! `context.grant` into a `Read` decision only while an approved grant matches
//! the caller, the table and the request's purpose, and the operator's permit
//! that tests `context has grant` decides what it opens and masks.
//!
//! Grants are for `Read`. Reading is what a request for access almost always
//! means, and keeping writes out makes the boundary one line in the Cedar
//! adapter rather than a property of every policy an operator writes.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::{Principal, PrincipalType};
use crate::labels::Labels;

/// The most grants kept on one table, decided ones included.
pub const MAX_GRANTS: usize = 256;

/// How long a decided or lapsed grant stays visible for review before it is
/// pruned. The audit trail keeps the history; this keeps the record bounded.
const RETAIN_DECIDED_DAYS: i64 = 30;

/// The longest reason or note kept, in bytes.
pub const MAX_NOTE_LEN: usize = 512;

/// A table's labels and grants.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Governance {
    /// Classification: object labels (Cedar tags) and field labels.
    #[serde(default, skip_serializing_if = "Labels::is_empty")]
    pub labels: Labels,
    /// Access requests and the grants they became.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
}

/// An edit applied atomically to a table's governance by
/// [`CatalogStore::update_governance`](crate::catalog::CatalogStore::update_governance).
pub type GovernanceEdit = Box<dyn FnOnce(&mut Governance) -> iceberg::Result<()> + Send>;

impl Governance {
    /// The approved, unexpired grant that lets `principal` read for `purpose`.
    pub fn active_grant(
        &self,
        principal: &Principal,
        purpose: Option<&str>,
        now: DateTime<Utc>,
    ) -> Option<&Grant> {
        let purpose = purpose?;
        self.grants.iter().find(|grant| {
            grant.is_active(now) && grant.purpose == purpose && grant.principal.is(principal)
        })
    }

    /// Drops grants decided or lapsed long enough ago that review no longer
    /// needs them.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let horizon = now - Duration::days(RETAIN_DECIDED_DAYS);
        self.grants.retain(|grant| match grant.state {
            GrantState::Pending => true,
            GrantState::Approved => grant.expires_at.is_none_or(|at| at > horizon),
            GrantState::Denied | GrantState::Revoked => {
                grant.decided_at.is_none_or(|at| at > horizon)
            }
        });
    }
}

/// One access request, and what became of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Grant {
    /// Stable id, named in every audit record about it.
    pub id: String,
    /// Who asked, and who the grant is for.
    pub principal: GrantPrincipal,
    /// The purpose it is for; the request must carry it for the grant to match.
    pub purpose: String,
    /// The term asked for, in days. The approver may shorten it.
    pub days: u32,
    /// Where it stands.
    pub state: GrantState,
    /// Why the requester asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When it was asked for.
    pub requested_at: DateTime<Utc>,
    /// Who approved, denied or revoked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<DateTime<Utc>>,
    /// Why, when the decider said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// When an approved grant lapses on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl Grant {
    /// A new request.
    pub fn request(
        principal: &Principal,
        purpose: &str,
        days: u32,
        reason: Option<String>,
    ) -> Self {
        Self {
            id: uuid::Uuid::now_v7().to_string(),
            principal: GrantPrincipal::of(principal),
            purpose: purpose.to_string(),
            days,
            state: GrantState::Pending,
            reason,
            requested_at: Utc::now(),
            decided_by: None,
            decided_at: None,
            note: None,
            expires_at: None,
        }
    }

    /// Approved and not yet expired.
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.state == GrantState::Approved && self.expires_at.is_some_and(|at| at > now)
    }
}

/// The principal a grant is for: a Cedar `User` or `ApiKey` in the table's
/// tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantPrincipal {
    /// `user` or `api_key`.
    pub kind: String,
    /// The principal's id, as policy names it.
    pub id: String,
}

impl GrantPrincipal {
    /// The kind and id Cedar would see for `principal`.
    pub fn of(principal: &Principal) -> Self {
        let kind = match principal.principal_type() {
            PrincipalType::ApiKey => "api_key",
            _ => "user",
        };
        Self {
            kind: kind.to_string(),
            id: principal.id().to_string(),
        }
    }

    /// Whether this names `principal`.
    pub fn is(&self, principal: &Principal) -> bool {
        *self == Self::of(principal)
    }
}

/// Where a grant stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GrantState {
    /// Asked for, not yet decided.
    Pending,
    /// Approved; active until `expires-at`.
    Approved,
    /// Refused.
    Denied,
    /// Approved, then withdrawn.
    Revoked,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthMethod, PrincipalBuilder};

    fn alice() -> Principal {
        PrincipalBuilder::new(
            "alice",
            "alice",
            PrincipalType::User,
            "acme",
            AuthMethod::Bearer,
        )
        .build()
    }

    fn approved(expires_in: Duration) -> Grant {
        let mut grant = Grant::request(&alice(), "training", 7, None);
        grant.state = GrantState::Approved;
        grant.expires_at = Some(Utc::now() + expires_in);
        grant
    }

    #[test]
    fn a_grant_matches_its_principal_and_purpose_until_it_expires() {
        let now = Utc::now();
        let live = Governance {
            grants: vec![approved(Duration::days(1))],
            ..Governance::default()
        };
        assert!(live.active_grant(&alice(), Some("training"), now).is_some());
        assert!(
            live.active_grant(&alice(), Some("analytics"), now)
                .is_none()
        );
        assert!(live.active_grant(&alice(), None, now).is_none());
        let bob = PrincipalBuilder::new(
            "bob",
            "bob",
            PrincipalType::User,
            "acme",
            AuthMethod::Bearer,
        )
        .build();
        assert!(live.active_grant(&bob, Some("training"), now).is_none());
        let lapsed = Governance {
            grants: vec![approved(Duration::seconds(-1))],
            ..Governance::default()
        };
        assert!(
            lapsed
                .active_grant(&alice(), Some("training"), now)
                .is_none()
        );
    }

    #[test]
    fn pruning_keeps_what_review_needs() {
        let now = Utc::now();
        let mut g = Governance {
            grants: vec![
                Grant::request(&alice(), "training", 7, None),
                approved(Duration::days(-(RETAIN_DECIDED_DAYS + 1))),
                approved(Duration::days(-1)),
            ],
            ..Governance::default()
        };
        g.prune(now);
        assert_eq!(g.grants.len(), 2, "only the long-lapsed grant goes");
    }
}

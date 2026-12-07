//! The record one security-relevant event produces.
//!
//! This module defines the *shape* of a record. Where records go, and what
//! happens when they cannot get there, is [`audit_sink`](super::audit_sink).
//!
//! # Every record goes to the sink
//!
//! A record is written through [`Auditor`](super::Auditor) or it does not
//! exist. Nothing here emits one on its own, and in particular nothing emits one
//! through `tracing`: a macro returns `()`, so a record written that way cannot
//! report that it was lost, and records on stderr are missing from the file a
//! deployment configured.
//!
//! # What is recorded
//!
//! Six things, one per [`AuditAction`]. The list is closed: a variant nothing
//! emits is a claim about the trail that reading the trail disproves.
//!
//! | Action | Emitted by | Fails the request if unrecordable |
//! |---|---|---|
//! | [`Authenticate`](AuditAction::Authenticate) | the auth middleware | no |
//! | [`Decision`](AuditAction::Decision) | [`guard`](crate::catalog::v1::guard) | for a permitted mutation |
//! | [`VendCredentials`](AuditAction::VendCredentials) | `loadTable`, `/credentials` | when a write credential was granted |
//! | [`SignRequest`](AuditAction::SignRequest) | `/sign` | when a write signature was minted |
//! | [`RateLimit`](AuditAction::RateLimit) | the auth middleware | no |
//! | [`Grant`](AuditAction::Grant) | the grants API | when access was approved or revoked |
//!
//! Every "yes" in that column is a grant that happened. Handing an engine a
//! credential that can `PutObject`, or signing a `DeleteObjects`, changes what
//! the world can do with the warehouse, so losing the record and keeping the
//! grant is the same trade as losing a commit record and keeping the commit.
//!
//! # Example
//!
//! ```
//! use rustberg::auth::{AuditEvent, Auditor};
//!
//! let auditor = Auditor::disabled();
//! auditor.record_lossy(
//!     &AuditEvent::authentication("api_key", true).with_principal_id("svc-etl"),
//! );
//! ```

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// The record format version every [`AuditEvent`] carries.
///
/// Bumped when a field is renamed, removed or changes meaning. Adding a field is
/// not a bump: a consumer ignores what it does not know.
pub const SCHEMA_VERSION: u32 = 1;

/// Where the JSON Schema of this version is published.
pub const SCHEMA_ID: &str = "https://hupe1980.github.io/rustberg/schemas/audit/v1.json";

// ============================================================================
// Audit Event Types
// ============================================================================

/// Which subsystem produced a record.
///
/// Coarse on purpose: it exists so a pipeline can route or retain the four
/// streams differently, not to classify events finely. [`AuditAction`] is the
/// field that says what happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    /// A caller presented a credential.
    Authentication,
    /// A policy decision was made about a resource.
    Authorization,
    /// Access to the object store was handed out, or withheld.
    StorageAccess,
    /// Something the server did that was not a request.
    System,
}

/// What happened.
///
/// One variant per event this server actually emits. See the module docs for
/// why the list is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// A credential was presented and accepted, or rejected.
    Authenticate,
    /// A policy decision was made. [`AuditEvent::operation`] names the action.
    Decision,
    /// A storage credential was vended, withheld, or could not be obtained.
    VendCredentials,
    /// A storage request was signed, or refused.
    SignRequest,
    /// A request was refused by a rate limit.
    RateLimit,
    /// Access was requested, approved, denied or revoked.
    /// [`AuditEvent::operation`] names which, [`AuditEvent::grant_id`] the grant.
    Grant,
}

/// How the audited event turned out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// It was permitted, and it worked.
    Success,
    /// Policy permitted it, and it failed anyway — a credential exchange that
    /// the cloud provider refused, for instance. Distinct from `Denied`,
    /// because one is a policy question and the other is an outage.
    Failure,
    /// Policy refused it.
    Denied,
    /// A rate limit refused it.
    RateLimited,
}

/// How loudly a record should read.
///
/// Derived from the outcome rather than chosen, so two records describing the
/// same kind of event never disagree about how serious it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    /// Something permitted happened.
    Info,
    /// Something was refused.
    Warning,
    /// Something broke.
    Error,
}

impl AuditSeverity {
    /// The severity an outcome implies.
    const fn of(outcome: AuditOutcome) -> Self {
        match outcome {
            AuditOutcome::Success => Self::Info,
            AuditOutcome::Denied | AuditOutcome::RateLimited => Self::Warning,
            AuditOutcome::Failure => Self::Error,
        }
    }
}

// ============================================================================
// Audit Event
// ============================================================================

/// One line of the audit trail.
///
/// Serialises to a single JSON object; the sink writes one per line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[cfg_attr(test, schemars(title = "Rustberg audit record", extend("$id" = SCHEMA_ID)))]
pub struct AuditEvent {
    /// The record format's version. A consumer that sees a version it does not
    /// know can stop, rather than read a renamed field as an absent one.
    pub schema_version: u32,

    /// Unique event identifier. UUIDv7, so records sort by time.
    #[serde(rename = "event_id")]
    pub id: String,

    /// Timestamp in milliseconds since the Unix epoch.
    #[serde(rename = "timestamp_ms")]
    pub timestamp: u64,

    /// The same instant, RFC 3339.
    #[serde(rename = "timestamp")]
    pub timestamp_iso: String,

    /// Which subsystem produced this.
    pub category: AuditCategory,

    /// What happened.
    pub action: AuditAction,

    /// How it turned out.
    pub outcome: AuditOutcome,

    /// How loudly it reads.
    pub severity: AuditSeverity,

    /// What was being done, in the vocabulary of the subsystem that recorded it.
    ///
    /// The Cedar action on a decision (`Read`, `Update`, …), whether a vended
    /// credential could write, whether a signed request read or wrote. A
    /// first-class field rather than a `details` entry, because it is half of
    /// what every query against this trail filters on — the other half being
    /// [`resource_id`](Self::resource_id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,

    /// Principal the request authenticated as.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,

    /// What kind of principal that is (`api_key`, `user`, …): a key and a token subject may share a name and
    /// are still two principals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_type: Option<String>,

    /// Tenant the principal belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,

    /// Address the request came from, as resolved by [`crate::remote_ip`].
    ///
    /// Absent when it could not be resolved, which is not the same as absent
    /// because nobody looked: a hop that cannot be read makes the address
    /// unknown, and inventing one would put a fiction in the trail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,

    /// The `X-Request-Id` echoed to the client, so a record joins to an
    /// application log line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,

    /// The `x-request-id` the client sent, when it sent one. Kept beside the
    /// server's own id, never in place of it: a caller choosing the correlation
    /// key could make its records collide with somebody else's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_request_id: Option<String>,

    /// How strongly the restriction behind a grant held: `none`,
    /// `architectural` or `cooperative`, with the reasons in `details`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<String>,

    /// What kind of thing was acted on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,

    /// Which one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,

    /// Policies that produced this decision.
    ///
    /// A first-class field rather than a `details` entry, because it is the one
    /// an operator greps for: "which rule allowed this?" is the question an
    /// audit trail exists to answer, and free-form details are neither stable
    /// nor documented.
    ///
    /// On a permit these are the permits that matched. On a denial they are the
    /// forbids that matched — and **empty on a denial means deny-by-default**:
    /// nothing forbade the request and nothing permitted it. That is a
    /// different situation to debug from an explicit `forbid`, so the record
    /// makes it visible rather than collapsing both into "denied".
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub matched_policies: Vec<String>,

    /// Identifier of the policy set in force when this decision was made.
    ///
    /// Content-derived, so two records sharing it were evaluated against
    /// byte-identical rules — including across replicas. A record whose version
    /// differs from today's was decided under policies that have since changed,
    /// which is exactly what makes an old decision reproducible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_set_version: Option<String>,

    /// Views this request said it arrived through, outermost first.
    ///
    /// From the `referenced-by` parameter, and a **claim by the caller** rather
    /// than anything this server resolved — no grant ever followed from it. It
    /// is a first-class field for the reason
    /// [`matched_policies`](Self::matched_policies) is: *"why did this principal
    /// load `payroll`"* is a question the trail is kept to answer, and it has a
    /// different answer when the chain says the load came through
    /// `finance/summary`.
    ///
    /// Empty both when the client sent no chain and when it sent one this server
    /// would not repeat — a `details` entry names the second case, so the two are
    /// distinguishable.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub referenced_by: Vec<String>,

    /// The `User-Agent` the client sent, verbatim and cut at 512 bytes: which
    /// engines actually call this catalog. **A claim**, like
    /// [`referenced_by`](Self::referenced_by) — the REST spec says a server
    /// must not authorize on it, and no policy can read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,

    /// Why the caller read: the purpose its credential attests, as policy saw it
    /// in `context.purpose`. Absent when the credential states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,

    /// The grant this record is about, or the grant a `Read` was decided
    /// under — present on both, so a grant's whole life and every read it
    /// opened join on one id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,

    /// Anything else the recording site wanted to carry.
    #[serde(skip_serializing_if = "HashMap::is_empty", default)]
    pub details: HashMap<String, String>,

    /// Why it failed, when the outcome is not a policy decision.
    ///
    /// Never a provider's own message: those name roles, endpoints and account
    /// identifiers. The recording site logs the detail where reading it needs
    /// access to the host, and puts a sentence here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AuditEvent {
    /// The empty record for one category and action.
    fn new(category: AuditCategory, action: AuditAction, outcome: AuditOutcome) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let timestamp_ms = now.as_millis() as u64;
        let timestamp_iso = chrono::DateTime::from_timestamp_millis(timestamp_ms as i64)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339();

        Self {
            schema_version: SCHEMA_VERSION,
            id: Uuid::now_v7().to_string(),
            timestamp: timestamp_ms,
            timestamp_iso,
            category,
            action,
            outcome,
            severity: AuditSeverity::of(outcome),
            operation: None,
            principal_id: None,
            principal_type: None,
            tenant_id: None,
            client_ip: None,
            request_id: None,
            client_request_id: None,
            enforcement: None,
            resource_type: None,
            resource_id: None,
            matched_policies: Vec::new(),
            referenced_by: Vec::new(),
            user_agent: None,
            purpose: None,
            grant_id: None,
            policy_set_version: None,
            details: HashMap::new(),
            error: None,
        }
    }

    // ========================================================================
    // The five events
    // ========================================================================

    /// A caller presented a credential.
    ///
    /// `method` is how it was presented — `api_key`, `jwt`, `anonymous`, `host`.
    /// A rejection carries no principal: nothing was established.
    pub fn authentication(method: &str, accepted: bool) -> Self {
        let outcome = if accepted {
            AuditOutcome::Success
        } else {
            AuditOutcome::Denied
        };
        Self::new(
            AuditCategory::Authentication,
            AuditAction::Authenticate,
            outcome,
        )
        .with_operation(method)
    }

    /// An authorization decision.
    ///
    /// Both outcomes are recorded. A trail of denials alone answers "who was
    /// turned away" but not "who read this table", which is where an
    /// investigation actually starts.
    pub fn decision(operation: &str, resource_type: &str, resource: &str, allowed: bool) -> Self {
        let outcome = if allowed {
            AuditOutcome::Success
        } else {
            AuditOutcome::Denied
        };
        Self::new(AuditCategory::Authorization, AuditAction::Decision, outcome)
            .with_operation(operation)
            .with_resource(resource_type, resource)
    }

    /// A storage credential was vended, withheld, or could not be obtained.
    ///
    /// `access` is what the caller actually walked away with — `read`,
    /// `read-write`, or `none` — and it is the field that makes this record
    /// worth keeping: the authorization record above it says the caller could
    /// `Read` the table, and only this one says whether the credential it
    /// received could also overwrite it. `none` is not the same as `read`: a
    /// withheld credential never had a width decided for it.
    pub fn credential_vend(access: &str, table: &str, outcome: AuditOutcome) -> Self {
        Self::new(
            AuditCategory::StorageAccess,
            AuditAction::VendCredentials,
            outcome,
        )
        .with_operation(access)
        .with_resource("table", table)
    }

    /// A storage request was signed, or refused.
    ///
    /// `operation` is `read` or `write`. The locations the request addressed go
    /// in `details`, because a `DeleteObjects` names up to a thousand of them
    /// and the record has to stay one line.
    pub fn request_sign(operation: &str, table: &str, allowed: bool) -> Self {
        let outcome = if allowed {
            AuditOutcome::Success
        } else {
            AuditOutcome::Denied
        };
        Self::new(
            AuditCategory::StorageAccess,
            AuditAction::SignRequest,
            outcome,
        )
        .with_operation(operation)
        .with_resource("table", table)
    }

    /// A restricted scan plan pre-signed its files: the grant that enforces a
    /// restriction, recorded with how strongly it held.
    ///
    /// One record per plan, however many files: the count and the grade are
    /// what an auditor asks about, and a URL per file would not stay one line.
    pub fn plan_presign(
        table: &str,
        files: usize,
        grade: &crate::auth::filter_alignment::Enforcement,
    ) -> Self {
        let mut event = Self::new(
            AuditCategory::StorageAccess,
            AuditAction::SignRequest,
            AuditOutcome::Success,
        )
        .with_operation("read")
        .with_resource("table", table)
        .with_detail("source", "scan_plan")
        .with_detail("files", files.to_string());
        event.enforcement = Some(grade.grade().to_string());
        if let crate::auth::filter_alignment::Enforcement::Cooperative { columns, masked } = grade {
            if !columns.is_empty() {
                event = event.with_detail(
                    "unaligned_columns",
                    columns.iter().cloned().collect::<Vec<_>>().join(","),
                );
            }
            if *masked {
                event = event.with_detail("masked", "true");
            }
        }
        event
    }

    /// A request was refused by a rate limit.
    ///
    /// `scope` is `ip` or `tenant` — which bucket ran out, since the two mean
    /// different things about who is responsible.
    pub fn rate_limit(scope: &str) -> Self {
        Self::new(
            AuditCategory::System,
            AuditAction::RateLimit,
            AuditOutcome::RateLimited,
        )
        .with_operation(scope)
    }

    /// Access was requested, approved, denied or revoked.
    ///
    /// `operation` is `request`, `approve`, `deny` or `revoke`. A request for
    /// a table that does not exist is recorded too, as `request` with no
    /// grant: it answers the caller like any other, and the trail is where an
    /// administrator sees somebody probing for names.
    pub fn grant(operation: &str, table: &str, grant_id: Option<&str>) -> Self {
        let mut event = Self::new(
            AuditCategory::Authorization,
            AuditAction::Grant,
            AuditOutcome::Success,
        )
        .with_operation(operation)
        .with_resource("table", table);
        event.grant_id = grant_id.map(str::to_string);
        event
    }

    // ========================================================================
    // Builders
    // ========================================================================

    /// Records the grant a decision was made under.
    #[must_use]
    pub fn with_grant(mut self, grant_id: Option<&str>) -> Self {
        self.grant_id = grant_id.map(str::to_string);
        self
    }

    /// Sets what was being done.
    fn with_operation<S: Into<String>>(mut self, operation: S) -> Self {
        self.operation = Some(operation.into());
        self
    }

    /// Sets the principal.
    #[must_use]
    pub fn with_principal_id<S: Into<String>>(mut self, id: S) -> Self {
        self.principal_id = Some(id.into());
        self
    }

    /// Sets the principal and its kind — what every record of an authenticated request carries.
    #[must_use]
    pub fn with_principal(mut self, principal: &crate::auth::Principal) -> Self {
        self.principal_id = Some(principal.id().to_string());
        self.principal_type = Some(principal.principal_type().as_str().to_string());
        self
    }

    /// Sets the tenant.
    #[must_use]
    pub fn with_tenant_id<S: Into<String>>(mut self, id: S) -> Self {
        self.tenant_id = Some(id.into());
        self
    }

    /// Sets the caller's address.
    #[must_use]
    pub fn with_client_ip(mut self, ip: IpAddr) -> Self {
        self.client_ip = Some(ip.to_string());
        self
    }

    /// Sets the caller's address, when there is one.
    ///
    /// The `Option`-taking form exists because every call site has one: the
    /// address is genuinely unknown for an in-process caller and for a
    /// forwarding chain that could not be read, and `if let` at each site was
    /// where records went missing.
    #[must_use]
    pub fn with_optional_client_ip(self, ip: Option<IpAddr>) -> Self {
        match ip {
            Some(ip) => self.with_client_ip(ip),
            None => self,
        }
    }

    /// Sets the request id.
    #[must_use]
    pub fn with_request_id<S: Into<String>>(mut self, id: S) -> Self {
        self.request_id = Some(id.into());
        self
    }

    /// Sets the request id, when there is one.
    #[must_use]
    pub fn with_optional_request_id(self, id: Option<&str>) -> Self {
        match id {
            Some(id) => self.with_request_id(id),
            None => self,
        }
    }

    /// Records the request id the client sent, when it sent one.
    #[must_use]
    pub fn with_optional_client_request_id(mut self, id: Option<&str>) -> Self {
        self.client_request_id = id.map(str::to_string);
        self
    }

    /// Records the view chain the request claimed to arrive through.
    ///
    /// An empty chain leaves the field off the record entirely rather than
    /// writing an empty list, so a reader can tell *no chain was sent* from
    /// *a chain was sent and could not be read* — the latter is a `details`
    /// entry the caller of this sets.
    #[must_use]
    pub fn with_referenced_by(mut self, chain: &[String]) -> Self {
        self.referenced_by = chain.to_vec();
        self
    }

    /// Records the client's `User-Agent`, cut at 512 bytes on a character
    /// boundary.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: Option<&str>) -> Self {
        self.user_agent = user_agent.map(|ua| {
            let mut end = ua.len().min(512);
            while !ua.is_char_boundary(end) {
                end -= 1;
            }
            ua[..end].to_string()
        });
        self
    }

    /// Records the purpose the request acted for.
    #[must_use]
    pub fn with_purpose(mut self, purpose: Option<&str>) -> Self {
        self.purpose = purpose.map(str::to_string);
        self
    }

    /// Sets what was acted on.
    #[must_use]
    pub fn with_resource<S1: Into<String>, S2: Into<String>>(
        mut self,
        resource_type: S1,
        resource_id: S2,
    ) -> Self {
        self.resource_type = Some(resource_type.into());
        self.resource_id = Some(resource_id.into());
        self
    }

    /// Records which rules decided, and which policy set they came from.
    #[must_use]
    pub fn with_policy_provenance(
        mut self,
        matched: &[String],
        policy_set_version: Option<String>,
    ) -> Self {
        self.matched_policies = matched.to_vec();
        self.policy_set_version = policy_set_version;
        self
    }

    /// Adds one detail.
    #[must_use]
    pub fn with_detail<K: Into<String>, V: Into<String>>(mut self, key: K, value: V) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }

    /// Records why something failed, and marks the outcome as a failure rather
    /// than a denial.
    #[must_use]
    pub fn with_error<S: Into<String>>(mut self, error: S) -> Self {
        self.error = Some(error.into());
        self.outcome = AuditOutcome::Failure;
        self.severity = AuditSeverity::of(AuditOutcome::Failure);
        self
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {

    /// The published schema is generated from this type, so it cannot describe
    /// a record the server does not write. Regenerate with
    /// `RUSTBERG_WRITE_SCHEMA=1 cargo test --lib audit_schema`.
    #[test]
    fn the_published_audit_schema_is_generated_from_the_record() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/site/static/schemas/audit/v1.json"
        );
        let generated =
            serde_json::to_string_pretty(&schemars::schema_for!(AuditEvent)).unwrap() + "\n";
        if std::env::var_os("RUSTBERG_WRITE_SCHEMA").is_some() {
            std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
            std::fs::write(path, &generated).unwrap();
        }
        let published = std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(
            crate::utils::normalize_newlines(&published),
            generated,
            "site/static/schemas/audit/v1.json is stale; regenerate it (see this test's doc)"
        );
    }

    /// Every record kind validates against the published schema's required
    /// fields and enums — the property a consumer relies on.
    #[test]
    fn every_record_kind_matches_the_published_schema() {
        let schema = serde_json::to_value(schemars::schema_for!(AuditEvent)).unwrap();
        let properties = schema["properties"].as_object().unwrap();
        let grade = crate::auth::filter_alignment::Enforcement::Architectural;
        for event in [
            AuditEvent::authentication("api_key", true),
            AuditEvent::decision("Read", "table", "db.t", true)
                .with_purpose(Some("analytics"))
                .with_user_agent(Some("Trino/480 (iceberg-rest)")),
            AuditEvent::credential_vend("read", "db.t", AuditOutcome::Success),
            AuditEvent::request_sign("read", "db.t", true),
            AuditEvent::plan_presign("db.t", 3, &grade),
            AuditEvent::rate_limit("ip"),
        ] {
            let json = serde_json::to_value(&event).unwrap();
            for key in json.as_object().unwrap().keys() {
                assert!(properties.contains_key(key), "`{key}` is not in the schema");
            }
            for required in schema["required"].as_array().unwrap() {
                assert!(
                    json.get(required.as_str().unwrap()).is_some(),
                    "{required} missing"
                );
            }
        }
    }

    /// The documented Iceberg table has exactly the record's columns.
    #[test]
    fn the_documented_audit_table_has_every_field() {
        let doc = include_str!("../../site/content/docs/security.md");
        let ddl = doc
            .split("CREATE TABLE audit.rustberg (")
            .nth(1)
            .and_then(|rest| rest.split(") USING iceberg").next())
            .expect("security.md documents the audit table");
        let mut columns: Vec<&str> = ddl
            .split(',')
            .filter_map(|c| c.split_whitespace().next())
            .filter(|c| c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_'))
            .collect();
        columns.sort_unstable();
        let schema = serde_json::to_value(schemars::schema_for!(AuditEvent)).unwrap();
        let mut fields: Vec<&str> = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(columns, fields);
    }

    #[test]
    fn a_user_agent_is_cut_on_a_character_boundary() {
        let long = "é".repeat(400);
        let cut = AuditEvent::rate_limit("ip").with_user_agent(Some(&long));
        assert!(cut.user_agent.unwrap().len() <= 512);
    }

    /// A consumer can tell a renamed field from an absent one only if every
    /// record says which format it is.
    #[test]
    fn every_record_names_its_schema_version() {
        let grade = crate::auth::filter_alignment::Enforcement::Architectural;
        for event in [
            AuditEvent::authentication("api_key", true),
            AuditEvent::decision("Read", "table", "db.t", true),
            AuditEvent::credential_vend("read", "db.t", AuditOutcome::Success),
            AuditEvent::request_sign("read", "db.t", true),
            AuditEvent::plan_presign("db.t", 3, &grade),
            AuditEvent::rate_limit("ip"),
        ] {
            let json = serde_json::to_value(&event).unwrap();
            assert_eq!(json["schema_version"], SCHEMA_VERSION, "{json}");
        }
    }
    use super::*;

    #[test]
    fn an_accepted_credential_is_a_success() {
        let event = AuditEvent::authentication("api_key", true).with_principal_id("svc-etl");

        assert_eq!(event.category, AuditCategory::Authentication);
        assert_eq!(event.action, AuditAction::Authenticate);
        assert_eq!(event.outcome, AuditOutcome::Success);
        assert_eq!(event.severity, AuditSeverity::Info);
        assert_eq!(event.operation.as_deref(), Some("api_key"));
    }

    /// A rejection is a warning, not an info line: it is the thing somebody
    /// watching this stream is watching for.
    #[test]
    fn a_rejected_credential_is_a_warning() {
        let event = AuditEvent::authentication("jwt", false);
        assert_eq!(event.outcome, AuditOutcome::Denied);
        assert_eq!(event.severity, AuditSeverity::Warning);
        assert!(event.principal_id.is_none(), "nothing was established");
    }

    /// The Cedar action is a field, not a `details` entry: `action` names the
    /// kind of event, and free-form details are neither stable nor documented.
    #[test]
    fn a_decision_names_its_action_in_a_field() {
        let event = AuditEvent::decision("Update", "table", "acme/web/events", true);

        assert_eq!(event.action, AuditAction::Decision);
        assert_eq!(event.operation.as_deref(), Some("Update"));
        assert_eq!(event.resource_id.as_deref(), Some("acme/web/events"));
        assert!(event.details.is_empty());
    }

    /// The point of the vending record: the decision above it says `Read` was
    /// permitted, and only this says the credential could also write.
    #[test]
    fn a_vending_record_says_whether_the_credential_could_write() {
        let event =
            AuditEvent::credential_vend("read-write", "acme/web/events", AuditOutcome::Success);

        assert_eq!(event.category, AuditCategory::StorageAccess);
        assert_eq!(event.operation.as_deref(), Some("read-write"));
    }

    #[test]
    fn a_refused_signature_is_denied_and_a_broken_exchange_is_a_failure() {
        let refused = AuditEvent::request_sign("write", "acme/web/events", false);
        assert_eq!(refused.outcome, AuditOutcome::Denied);
        assert_eq!(refused.severity, AuditSeverity::Warning);

        let broken = AuditEvent::credential_vend("read", "t", AuditOutcome::Success)
            .with_error("the credential exchange failed");
        assert_eq!(broken.outcome, AuditOutcome::Failure);
        assert_eq!(broken.severity, AuditSeverity::Error);
    }

    #[test]
    fn optional_fields_are_omitted_rather_than_null() {
        let event = AuditEvent::rate_limit("ip");
        let json: serde_json::Value = serde_json::to_value(&event).unwrap();

        assert_eq!(json["action"], "rate_limit");
        assert_eq!(json["operation"], "ip");
        assert!(json.get("principal_id").is_none());
        assert!(json.get("details").is_none());
    }

    /// An unresolved address is absent, never a placeholder: the trail must not
    /// claim a request came from somewhere it might not have.
    #[test]
    fn an_unknown_address_leaves_the_field_out() {
        let event = AuditEvent::authentication("api_key", false).with_optional_client_ip(None);
        assert!(event.client_ip.is_none());

        let known = AuditEvent::authentication("api_key", true)
            .with_optional_client_ip(Some("10.0.0.5".parse().unwrap()));
        assert_eq!(known.client_ip.as_deref(), Some("10.0.0.5"));
    }

    #[test]
    fn records_sort_by_time_through_their_ids() {
        let first = AuditEvent::rate_limit("ip");
        let second = AuditEvent::rate_limit("ip");
        assert!(first.id < second.id, "UUIDv7 ids must be ordered");
    }
}

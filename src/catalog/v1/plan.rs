//! Server-side scan planning: `POST …/tables/{table}/plan`.
//!
//! The catalog reads the snapshot's manifests, prunes the files a filter cannot
//! match, and hands the engine the surviving scan tasks. That moves the manifest
//! read off every engine and onto one server that can cache it — and it is the
//! step that makes a *policy* decision about which files a caller is told about
//! at all.
//!
//! # Policy is part of the filter
//!
//! A `@row_filter` on a matching permit is an Iceberg [JSON
//! predicate](crate::predicate), so it is conjoined with the client's own filter
//! before pruning, and both halves come back as the task's `residual-filter`. A
//! caller under a row filter is therefore told about *fewer files* than one
//! without — which is the first half of row-level security, and the half a
//! catalog can actually perform.
//!
//! # What planning is, and is not
//!
//! Planning **selects**; on its own it does not enforce. A client that ignores
//! the plan and fetches a file directly still succeeds, because it may still
//! hold a credential. Planning becomes enforcement only when paired with
//! something that makes an unplanned file unfetchable, and nothing here does
//! that: a signature is confined to the whole table, not to the files one plan
//! named. So a filtered table is still refused a credential and a signature —
//! planning narrows a *cooperating* client, and says so.
//!
//! # Answered synchronously
//!
//! The spec allows `planTableScan` to answer `completed` with the tasks inline,
//! in which case `plan-tasks` and `fetchScanTasks` are never used. Rustberg
//! answers that way and issues no work to poll for: a plan id would mean
//! per-plan server-side state, which a replica set cannot share without a
//! session store, and that trades the stateless-replica property for an
//! optimisation that only matters on scans large enough to be rare.
//!
//! The `plan-id` the response carries is therefore an identifier for a plan that
//! is already finished. `GET`ting it reports that nothing is in progress, and
//! cancelling it succeeds because there is nothing to cancel.

use std::collections::{HashMap, HashSet};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::{StreamExt, TryStreamExt};
use iceberg::spec::{
    DataContentType, DataFile, Datum, ManifestStatus, PrimitiveLiteral, Schema, Struct, StructType,
    TableMetadata, Type,
};
use iceberg::table::Table;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::extract::{Json, TablePath};
use super::guard::{self, Target};
use crate::app::AppState;
use crate::auth::{Action, AuthenticatedPrincipal, Obligations, RequestFacts};
use crate::error::{AppError, Result};
use crate::predicate::{CaseSensitivity, parse_policy_predicate, parse_predicate};

/// Most files one plan may return.
///
/// A plan is one response, so an unbounded scan is an unbounded body. Past this
/// the request is refused with a message naming the bound, rather than
/// truncated: a silently short plan is a query that quietly reads less than it
/// asked for.
const MAX_TASKS: usize = 25_000;

// ============================================================================
// Request
// ============================================================================

/// `PlanTableScanRequest`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PlanTableScanRequest {
    /// Snapshot to scan. Defaults to the table's current snapshot.
    #[serde(default)]
    pub snapshot_id: Option<i64>,
    /// Schema fields to project.
    #[serde(default)]
    pub select: Option<Vec<String>>,
    /// Filter, as an Iceberg JSON expression.
    #[serde(default)]
    pub filter: Option<Value>,
    /// Hint only; the plan is complete regardless.
    #[serde(default)]
    pub min_rows_requested: Option<i64>,
    /// Whether field names match case-sensitively.
    #[serde(default = "default_true")]
    pub case_sensitive: bool,
    /// Use the schema the snapshot was written with, rather than the table's.
    #[serde(default)]
    pub use_snapshot_schema: bool,
    /// Incremental scan start (exclusive).
    #[serde(default)]
    pub start_snapshot_id: Option<i64>,
    /// Incremental scan end (inclusive).
    #[serde(default)]
    pub end_snapshot_id: Option<i64>,
    /// Fields to send column statistics for. Absent means none.
    #[serde(default)]
    pub stats_fields: Option<Vec<String>>,
}

const fn default_true() -> bool {
    true
}

// ============================================================================
// Response
// ============================================================================

/// `CompletedPlanningWithIDResult`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
struct CompletedPlan {
    status: &'static str,
    plan_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    delete_files: Vec<Value>,
    file_scan_tasks: Vec<Value>,
}

// ============================================================================
// Handler
// ============================================================================

/// `POST /v1/{prefix}/namespaces/{namespace}/tables/{table}/plan`
///
/// # Errors
///
/// - `404` for a table the caller cannot see, or a snapshot that does not exist.
/// - `403` when a mask cannot be resolved against this table, when a mask covers
///   a partition column, or when `stats-fields` names a masked column. Note that
///   a policy *row filter* this table cannot carry is not one of these: it
///   selects no files, matching what `loadTable` publishes for it.
/// - `400` for a filter this catalog cannot bind, or a scan larger than
///   this catalog's per-plan file limit.
/// - `501` for an incremental scan, which is not implemented.
pub async fn plan_table_scan(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    table: TablePath,
    _headers: HeaderMap,
    Json(payload): Json<PlanTableScanRequest>,
) -> Result<Response> {
    let (namespace, name) = (table.namespace().clone(), table.name().to_string());

    let authorized = guard::authorize(
        &state,
        &principal,
        &request,
        &namespace,
        Target::Table(&name),
        Action::Read,
    )
    .await?;

    // Asked of the backend this namespace routes to, not of `state.capabilities`
    // — which is the *intersection* `GET /v1/config` publishes. A refusal is
    // per-request, so one read-only `rest` mount must remove planning from what
    // this catalog advertises without removing it from the native tables beside
    // it.
    if !state
        .catalog
        .capabilities_for(Some(&namespace))
        .scan_planning
    {
        return Err(AppError::NotSupported(
            "This namespace is served by a mount whose storage this catalog does not \
             manage, so it cannot read the manifests a scan plan is built from. Plan \
             client-side against the metadata `loadTable` returns."
                .to_string(),
        ));
    }

    if payload.start_snapshot_id.is_some() || payload.end_snapshot_id.is_some() {
        return Err(AppError::NotSupported(
            "Incremental scan planning (start-snapshot-id / end-snapshot-id) is not \
             implemented. Plan the snapshot directly instead."
                .to_string(),
        ));
    }

    let loaded = state
        .catalog
        .load_table(&iceberg::TableIdent::new(namespace, name))
        .await?;

    let mut tasks = build_plan(&loaded, &payload, &authorized.obligations).await?;

    // A restricted table is refused a credential and a signature, so its plan
    // names files the caller has no way to fetch. Pre-signing them here is what
    // closes that loop — and it is the only delegation whose scope is *exactly*
    // the set policy permits, because the set was computed one line above.
    let presigned = presign_planned_files(&state, &authorized, &loaded, &mut tasks).await?;

    // Graded against the snapshot this plan read, which is what the files it
    // names were written under.
    let snapshot = match payload.snapshot_id {
        Some(id) => loaded.metadata().snapshot_by_id(id),
        None => loaded.metadata().current_snapshot(),
    };
    let grade = super::enforcement::grade(&loaded, snapshot, &authorized.obligations).await;

    // The pre-signed URLs are a grant of storage access, and the one that
    // enforces the restriction: recorded once per plan, with how strongly it
    // held. A read grant degrades like any other read record.
    if presigned > 0 {
        let event =
            crate::auth::AuditEvent::plan_presign(&authorized.resource_path(), presigned, &grade)
                .with_principal(authorized.principal())
                .with_tenant_id(authorized.principal().tenant_id())
                .with_optional_client_ip(authorized.request().source_ip)
                .with_optional_request_id(authorized.request().request_id.as_deref())
                .with_optional_client_request_id(authorized.request().client_request_id.as_deref());
        state.auditor.record_lossy(&event);
    }

    let mut response = (StatusCode::OK, axum::Json(tasks)).into_response();
    super::enforcement::insert_header(&mut response, &grade);
    Ok(response)
}

/// Replaces each planned file's `file-path` with a pre-signed URL.
///
/// Only for a table carrying obligations, which is refused a credential and a
/// signature and would otherwise be planned but unreadable. The scope is exact by
/// construction: the permitted set is not checked against afterwards, it *is* the
/// plan.
///
/// Two things this must keep. It does not relax the credential refusal — the
/// caller still gets no `storage-credentials` and no signer block. And it signs
/// **reads** only: a pre-signed write is a URL that overwrites an object for
/// whoever holds it until it expires, which is why
/// [`RequestSigner::presign_get`] has no write form.
///
/// A pre-signed URL carries its authorisation in the string, so it is replayable
/// until it expires — hence a short, configurable TTL.
async fn presign_planned_files(
    state: &AppState,
    authorized: &guard::Authorized,
    table: &iceberg::table::Table,
    plan: &mut CompletedPlan,
) -> Result<usize> {
    if authorized.obligations.is_empty() || !state.signing.enabled {
        return Ok(0);
    }

    // The same bound vending answers, asked the same way: this server pre-signs
    // only for storage it manages. A mount's files belong to somebody else, and
    // a remote reporting a location inside *this* warehouse must not earn a URL
    // for it.
    let location = table.metadata().location().to_string();
    if !crate::location::is_vendable(state.request_signer.allowed_prefixes(), &location) {
        return Ok(0);
    }

    let ttl = state.signing.presign_ttl;
    let region = state
        .signing
        .fallback_region
        .clone()
        .unwrap_or_else(|| "us-east-1".to_string());

    require_attachable_deletes(plan)?;

    let mut signed_count = 0;
    for file in planned_files_mut(plan) {
        let Some(path) = file.get("file-path").and_then(Value::as_str) else {
            continue;
        };

        let uri = planned_file_uri(&location, path, &region, &state.signing)?;
        let signed = state
            .request_signer
            .presign_get(&uri, &region, ttl)
            .await
            .map_err(|e| AppError::Internal(format!("could not pre-sign '{path}': {e}")))?;
        file["file-path"] = json!(signed);
        signed_count += 1;
    }

    Ok(signed_count)
}

/// Every file a plan names: each task's data file, then the delete files.
fn planned_files_mut(plan: &mut CompletedPlan) -> impl Iterator<Item = &mut Value> {
    plan.file_scan_tasks
        .iter_mut()
        .filter_map(|task| task.get_mut("data-file"))
        .chain(plan.delete_files.iter_mut())
}

/// The reserved field id of a position-delete file's `file_path` column.
const POSITION_DELETE_FILE_PATH: i32 = 2_147_483_546;

/// The data file every row of a delete file deletes from, when there is one.
///
/// The manifest's `referenced_data_file` when the writer set it — mandatory for a
/// deletion vector. Otherwise a position delete's `file_path` bounds: lower equal
/// to upper is a file-scoped delete, which is how a reader that predates the
/// field recognises one. A partition-scoped delete has no such file.
fn referenced_data_file(file: &DataFile) -> Option<String> {
    if let Some(path) = file.referenced_data_file() {
        return Some(path);
    }
    if file.content_type() != DataContentType::PositionDeletes {
        return None;
    }
    let lower = file.lower_bounds().get(&POSITION_DELETE_FILE_PATH)?;
    let upper = file.upper_bounds().get(&POSITION_DELETE_FILE_PATH)?;
    match (lower.literal(), upper.literal()) {
        (PrimitiveLiteral::String(lower), PrimitiveLiteral::String(upper)) if lower == upper => {
            Some(lower.clone())
        }
        _ => None,
    }
}

/// Refuses a plan whose position deletes cannot survive pre-signing.
///
/// Pre-signing turns every `file-path` into a URL, but a position-delete file's
/// rows name their data file by its original location. A reader matches the two
/// through `referenced-data-file`, which keeps that location; a delete without
/// one — partition-scoped, naming several files — matches nothing, and the rows
/// it deletes come back. Refused, because a plan that returns deleted rows is a
/// worse answer than none.
fn require_attachable_deletes(plan: &CompletedPlan) -> Result<()> {
    let unattachable = plan.delete_files.iter().any(|file| {
        file.get("content").and_then(Value::as_str) == Some("position-deletes")
            && file.get("referenced-data-file").is_none()
    });
    if unattachable {
        return Err(AppError::NotSupported(
            "This restricted table has partition-scoped position deletes: one delete file \
             naming several data files. A pre-signed plan cannot keep those deletes matched \
             to their rows, so it is refused rather than returning deleted rows. Rewrite the \
             position deletes file-scoped (`write.delete.granularity=file`, then a \
             rewrite-position-deletes run) and plan again."
                .to_string(),
        ));
    }
    Ok(())
}

/// The URL one planned file will be pre-signed at, with the two checks that have
/// to pass first.
///
/// Separated from the signing loop because these are the parts that can be wrong
/// on a file the loop never reaches in a test: containment, and whether the
/// location has a pre-signed form at all.
///
/// # Errors
///
/// [`AppError::Internal`] for a file outside the table's own storage, and
/// [`AppError::NotSupported`] for a location with no pre-signed form here.
fn planned_file_uri(
    table_location: &str,
    path: &str,
    region: &str,
    config: &super::sign::SigningEndpointConfig,
) -> Result<String> {
    // Every file in the plan must be inside the table whose plan it is. The
    // planner reads the snapshot's own manifests, so this holds by construction —
    // but a manifest is written by an engine, and a path in one is the same
    // untrusted input a purge already refuses to follow outside the table's
    // location. Issuing a URL for it would be that hole with a signature on it.
    if !crate::location::is_within(table_location, path) {
        return Err(AppError::Internal(format!(
            "the plan named '{path}', which is outside this table's own storage. No URL \
            is issued for it."
        )));
    }

    super::sign::object_url(path, region, config).ok_or_else(|| {
        AppError::NotSupported(format!(
            "This table's files are at '{path}', which this server cannot pre-sign — only \
            S3 locations have a pre-signed URL form here. A restricted table on other \
            storage is planned but not delegated."
        ))
    })
}

/// `GET …/plan/{plan-id}`
///
/// Rustberg answers every plan synchronously, so there is never a plan in
/// progress to report on. The spec's error for a plan id the server does not
/// know is what this is.
///
/// # Errors
///
/// Always [`AppError::NoSuchPlan`], after the caller has been authorized — an
/// unauthorized caller must not learn that a plan id is unknown either.
pub async fn fetch_planning_result(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    table: TablePath,
) -> Result<Response> {
    guard::authorize(
        &state,
        &principal,
        &request,
        table.namespace(),
        Target::Table(table.name()),
        Action::Read,
    )
    .await?;

    Err(AppError::NoSuchPlan(
        "This catalog completes every plan in the response to planTableScan, so there is \
         no plan to poll for."
            .to_string(),
    ))
}

/// `POST …/tables/{table}/tasks`
///
/// `fetchScanTasks` exchanges a `plan-task` for the file scan tasks it stands
/// for. Rustberg never issues one — every plan is answered inline — so no
/// `plan-task` this endpoint could be handed is one it produced.
///
/// Routed anyway, and for the same reason `GET …/plan/{plan-id}` is: a client
/// that calls it should get the spec's own answer for an unknown task rather
/// than a router `404` with no Iceberg error body, which a client reports as
/// "the catalog does not implement the REST protocol" instead of "there is no
/// such plan task".
///
/// # Errors
///
/// Always [`AppError::NoSuchPlanTask`], after the caller has been authorized —
/// an unauthorized caller must not learn that a plan task is unknown either.
pub async fn fetch_scan_tasks(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    table: TablePath,
) -> Result<Response> {
    guard::authorize(
        &state,
        &principal,
        &request,
        table.namespace(),
        Target::Table(table.name()),
        Action::Read,
    )
    .await?;

    Err(AppError::NoSuchPlanTask(
        "This catalog completes every plan in the response to planTableScan and issues no \
         plan-tasks, so there is no task to fetch. The file scan tasks are in the \
         planTableScan response itself."
            .to_string(),
    ))
}

/// `DELETE …/plan/{plan-id}`
///
/// Cancelling a plan that already completed is a no-op, and reporting it as one
/// is what lets a client clean up unconditionally.
///
/// # Errors
///
/// Whatever the guard reports for a table the caller cannot see or use.
pub async fn cancel_planning(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequestFacts(request): RequestFacts,
    table: TablePath,
) -> Result<StatusCode> {
    guard::authorize(
        &state,
        &principal,
        &request,
        table.namespace(),
        Target::Table(table.name()),
        Action::Read,
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// Planning
// ============================================================================

/// Plans the scan and encodes it in the shape the spec defines.
async fn build_plan(
    table: &Table,
    request: &PlanTableScanRequest,
    obligations: &Obligations,
) -> Result<CompletedPlan> {
    let metadata = table.metadata();

    let snapshot = match request.snapshot_id {
        Some(id) => Some(metadata.snapshot_by_id(id).ok_or_else(|| {
            AppError::NoSuchSnapshot(format!("Snapshot {id} does not exist in this table"))
        })?),
        None => metadata.current_snapshot(),
    };

    let schema = match (request.use_snapshot_schema, snapshot) {
        (true, Some(snapshot)) => snapshot.schema(metadata).map_err(AppError::from)?,
        _ => metadata.current_schema().clone(),
    };

    // The client's `case-sensitive` flag governs *binding*, so it reaches the
    // predicate reader as well as the scan builder. The policy filter binds the
    // same way: a caller scanning case-insensitively and a policy filter refused
    // for a case mismatch would be a restriction that silently stops applying.
    let case = CaseSensitivity::from_flag(request.case_sensitive);

    // Validated before the empty-table shortcut below. A malformed filter must
    // be a `400` whether or not the table happens to hold data yet: accepting
    // one today and refusing it after the first commit is the worst possible
    // moment to find out.
    let requested = request
        .filter
        .as_ref()
        .map(|json| parse_predicate(json, &schema, case))
        .transpose()
        .map_err(AppError::from)?;

    // What policy permits this caller to see, as a predicate. Permits grant, so
    // the matching filters are OR-ed; the scan is the conjunction of that and
    // whatever the client asked for.
    let filter = match (requested, policy_predicate(obligations, &schema, case)) {
        (Some(requested), Some(policy)) => Some(requested.and(policy)),
        (Some(only), None) | (None, Some(only)) => Some(only),
        (None, None) => None,
    };

    // Resolved once per plan, and before anything is served: a mask that names no
    // column in this schema refuses the request here rather than withholding
    // nothing further down.
    let masked = masked_field_ids(metadata, obligations)?;

    refuse_masked_partition_columns(metadata, &masked)?;

    let stats_fields = stats_field_ids(request.stats_fields.as_deref(), &schema, case, &masked)?;

    // The residual carries the policy filter too, or a cooperating engine
    // applies only half of what the plan was built from — and the half it drops
    // is the one policy cares about.
    let residual = residual_filter(request.filter.as_ref(), obligations, &schema);

    // A table with no snapshot has no files. That is a complete plan, not an
    // error: `CREATE TABLE` then `SELECT` is an ordinary sequence.
    let Some(snapshot) = snapshot else {
        return Ok(CompletedPlan {
            status: "completed",
            plan_id: new_plan_id(),
            delete_files: Vec::new(),
            file_scan_tasks: Vec::new(),
        });
    };

    let mut scan = table
        .scan()
        .snapshot_id(snapshot.snapshot_id())
        .with_case_sensitive(request.case_sensitive);
    if let Some(filter) = filter {
        scan = scan.with_filter(filter);
    }
    scan = match request.select.as_ref() {
        Some(columns) => scan.select(columns.clone()),
        None => scan.select_all(),
    };

    // One more than the limit, and no further. Collecting the whole stream and
    // then measuring it would make an unbounded scan an unbounded allocation —
    // the refusal would arrive only after the memory it exists to avoid had
    // already been taken.
    let tasks: Vec<iceberg::scan::FileScanTask> = scan
        .build()
        .map_err(AppError::from)?
        .plan_files()
        .await
        .map_err(AppError::from)?
        .take(MAX_TASKS + 1)
        .try_collect()
        .await
        .map_err(AppError::from)?;

    if tasks.len() > MAX_TASKS {
        return Err(AppError::BadRequest(format!(
            "This scan plans more than this catalog's limit of {MAX_TASKS} files for one \
             response. Narrow the filter, or plan against a smaller snapshot."
        )));
    }

    // Statistics are sent only for the fields the client named, and delete files
    // have to be described in full — both need the manifest entry rather than
    // the scan task, so the manifests are re-read only when one of them applies.
    let delete_paths: HashSet<&str> = tasks
        .iter()
        .flat_map(|task| task.deletes().iter().map(|d| d.file_path.as_str()))
        .collect();

    let wanted: HashSet<&str> = if stats_fields.is_some() {
        tasks
            .iter()
            .map(|task| task.data_file_path())
            .chain(delete_paths.iter().copied())
            .collect()
    } else {
        delete_paths.iter().copied().collect()
    };

    let files = if wanted.is_empty() {
        HashMap::new()
    } else {
        read_manifest_files(table, snapshot, &wanted).await?
    };

    let partition_types = partition_types(metadata);

    // Delete files first: a task references them by index into this list.
    //
    // Ordered, because `delete_paths` is a set: two identical requests must
    // produce identical responses, or a client that caches or diffs a plan sees
    // churn that is not in the table.
    let mut ordered_deletes: Vec<&str> = delete_paths.iter().copied().collect();
    ordered_deletes.sort_unstable();

    let mut delete_index: HashMap<String, usize> = HashMap::new();
    let mut delete_files = Vec::new();
    for path in &ordered_deletes {
        let (file, spec_id) = files.get(*path).ok_or_else(|| {
            AppError::Internal(format!(
                "the scan referenced delete file '{path}', which is not in the snapshot's \
                 manifests"
            ))
        })?;
        delete_index.insert((*path).to_string(), delete_files.len());
        delete_files.push(content_file_json(
            file,
            *spec_id,
            &schema,
            &partition_types,
            stats_fields.as_ref(),
        )?);
    }

    let mut file_scan_tasks = Vec::with_capacity(tasks.len());
    for task in &tasks {
        let data_file = match files.get(task.data_file_path()) {
            Some((file, spec_id)) => content_file_json(
                file,
                *spec_id,
                &schema,
                &partition_types,
                stats_fields.as_ref(),
            )?,
            None => data_file_json_from_task(task, &partition_types)?,
        };

        let mut entry = Map::new();
        entry.insert("data-file".to_string(), data_file);

        if !task.deletes().is_empty() {
            let references: Vec<Value> = task
                .deletes()
                .iter()
                .filter_map(|d| delete_index.get(&d.file_path))
                .map(|index| json!(index))
                .collect();
            entry.insert(
                "delete-file-references".to_string(),
                Value::Array(references),
            );
        }

        // The same residual on every task, rather than one narrowed per file.
        // That is always correct — the client applies it — and never claims a
        // pruning that did not happen.
        if let Some(residual) = residual.as_ref() {
            entry.insert("residual-filter".to_string(), residual.clone());
        }

        file_scan_tasks.push(Value::Object(entry));
    }

    Ok(CompletedPlan {
        status: "completed",
        plan_id: new_plan_id(),
        delete_files,
        file_scan_tasks,
    })
}

/// Names a plan that is already finished.
fn new_plan_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Reads the snapshot's manifests, keeping the entries `wanted` names.
async fn read_manifest_files(
    table: &Table,
    snapshot: &iceberg::spec::SnapshotRef,
    wanted: &HashSet<&str>,
) -> Result<HashMap<String, (DataFile, i32)>> {
    let manifest_list = table
        .manifest_list_reader(snapshot)
        .load()
        .await
        .map_err(AppError::from)?;

    let mut found = HashMap::new();
    for manifest_file in manifest_list.entries() {
        let manifest = table
            .manifest_reader()
            .read(manifest_file)
            .await
            .map_err(AppError::from)?;

        for entry in manifest.entries() {
            if entry.status() == ManifestStatus::Deleted {
                continue;
            }
            let path = entry.data_file().file_path();
            if wanted.contains(path) {
                // The spec id belongs to the manifest, not to the entry: a
                // `DataFile` does not carry it in public API.
                found.insert(
                    path.to_string(),
                    (entry.data_file().clone(), manifest_file.partition_spec_id),
                );
            }
        }

        if found.len() == wanted.len() {
            break;
        }
    }

    Ok(found)
}

/// Every field id policy withholds on this table, a masked struct's descendants
/// included.
///
/// A `@column_mask` names a column and a `commitTable` may rename one, so a name
/// that does not resolve is **two different facts**, and the table's schema
/// history is what separates them:
///
/// - resolves in an **older** schema — renamed or dropped out from under the
///   policy, so the mask now withholds nothing: [`AppError::Forbidden`];
/// - resolves in **no** schema this table ever had — a broad permit's mask that
///   is about other tables, so there is nothing here to withhold: skipped.
///
/// Ids rather than names because an id survives a rename, which is why the spec
/// addresses restrictions by field id too.
///
/// # Errors
///
/// [`AppError::Forbidden`] naming a mask whose column this table has dropped or
/// renamed.
pub(crate) fn masked_field_ids(
    metadata: &iceberg::spec::TableMetadata,
    obligations: &Obligations,
) -> Result<HashSet<i32>> {
    let mut masked: Option<HashSet<i32>> = None;
    for mask in &obligations.column_masks {
        let ids = mask_field_ids(metadata, mask)?;
        masked = Some(match masked {
            None => ids,
            Some(acc) => acc.intersection(&ids).copied().collect(),
        });
    }
    Ok(masked.unwrap_or_default())
}

/// The field-ids one permit's mask withholds on this table, nested fields
/// included. Intersected across permits only after this expansion, so a permit
/// masking the struct `user` and another masking `user.ssn` both withhold
/// `user.ssn`.
fn mask_field_ids(
    metadata: &iceberg::spec::TableMetadata,
    mask: &crate::auth::Mask,
) -> Result<HashSet<i32>> {
    let schema = metadata.current_schema();
    let mut ids: HashSet<i32> = mask
        .field_ids
        .iter()
        .copied()
        .filter(|id| schema.field_by_id(*id).is_some())
        .collect();

    for column in &mask.columns {
        let Some(field) = schema
            .field_by_name(column)
            .or_else(|| schema.field_by_name_case_insensitive(column))
        else {
            // Not in the current schema. Was it ever?
            let once_had = metadata.schemas_iter().any(|past| {
                past.field_by_name(column).is_some()
                    || past.field_by_name_case_insensitive(column).is_some()
            });
            if once_had {
                return Err(AppError::Forbidden(format!(
                    "Policy withholds the column '{column}', which this table had and no \
                     longer has — it was renamed or dropped. The mask now withholds \
                     nothing, so the request is refused rather than served with the \
                     restriction quietly missing. Update the policy to the current name, \
                     or mask by label so a rename cannot escape it."
                )));
            }
            // This table never had it, so the mask is about other tables and
            // there is nothing here to withhold.
            continue;
        };
        ids.insert(field.id);
    }

    // A mask on a struct covers everything under it, walked structurally rather
    // than inferred from the dotted path. Iceberg *renders* a nested field as
    // `user.address.zip`, but nothing forbids a top-level column literally named
    // `user.address` — and a prefix test cannot tell the two apart. The nesting
    // is in the schema; there is no need to guess at it.
    let nested: Vec<i32> = ids
        .iter()
        .flat_map(|id| descendant_ids(schema, *id))
        .collect();
    ids.extend(nested);
    Ok(ids)
}

/// Every field id nested beneath `id`, by walking the schema's own structure.
///
/// A struct's fields, a list's element and both halves of a map. Empty for a
/// primitive, and for an id this schema does not have.
pub(crate) fn descendant_ids(schema: &Schema, id: i32) -> Vec<i32> {
    fn walk(field: &iceberg::spec::NestedFieldRef, out: &mut Vec<i32>) {
        match &*field.field_type {
            Type::Struct(structure) => {
                for nested in structure.fields() {
                    out.push(nested.id);
                    walk(nested, out);
                }
            }
            Type::List(list) => {
                out.push(list.element_field.id);
                walk(&list.element_field, out);
            }
            Type::Map(map) => {
                out.push(map.key_field.id);
                walk(&map.key_field, out);
                out.push(map.value_field.id);
                walk(&map.value_field, out);
            }
            Type::Primitive(_) | Type::Variant(_) => {}
        }
    }

    let mut out = Vec::new();
    if let Some(field) = schema.field_by_id(id) {
        walk(field, &mut out);
    }
    out
}

/// Each field id mapped to the id of the field that encloses it.
///
/// Built from the schema's own nesting, which is the only thing that knows it.
/// Top-level fields are absent, so walking up terminates.
pub(crate) fn parent_ids(schema: &Schema) -> HashMap<i32, i32> {
    fn walk(field: &iceberg::spec::NestedFieldRef, out: &mut HashMap<i32, i32>) {
        let child = |nested: &iceberg::spec::NestedFieldRef, out: &mut HashMap<i32, i32>| {
            out.insert(nested.id, field.id);
            walk(nested, out);
        };
        match &*field.field_type {
            Type::Struct(structure) => {
                for nested in structure.fields() {
                    child(nested, out);
                }
            }
            Type::List(list) => child(&list.element_field, out),
            Type::Map(map) => {
                child(&map.key_field, out);
                child(&map.value_field, out);
            }
            Type::Primitive(_) | Type::Variant(_) => {}
        }
    }

    let mut out = HashMap::new();
    for field in schema.as_struct().fields() {
        walk(field, &mut out);
    }
    out
}

/// The field ids to send statistics for, or `None` when the client asked for
/// none.
///
/// Statistics carry a column's minimum and maximum value, so sending them for a
/// masked column publishes exactly what the mask hides. The check is on the
/// **field id** resolved by [`masked_field_ids`], so a mask on a struct covers
/// the fields beneath it and a renamed column has already been refused rather
/// than silently matching nothing.
///
/// The field the *client* named resolves with the request's own
/// `case-sensitive` flag, like every other column reference in a plan — see
/// [`CaseSensitivity`].
///
/// # Errors
///
/// [`AppError::BadRequest`] naming a field the schema does not have, or
/// [`AppError::Forbidden`] naming one policy withholds.
fn stats_field_ids(
    names: Option<&[String]>,
    schema: &Schema,
    case: CaseSensitivity,
    masked: &HashSet<i32>,
) -> Result<Option<HashSet<i32>>> {
    let Some(names) = names else { return Ok(None) };

    let mut ids = HashSet::new();
    for name in names {
        let field = match case {
            CaseSensitivity::Sensitive => schema.field_by_name(name),
            CaseSensitivity::Insensitive => schema.field_by_name_case_insensitive(name),
        }
        .ok_or_else(|| {
            AppError::BadRequest(format!(
                "stats-fields names '{name}', which this table has no"
            ))
        })?;

        // Statistics carry a column's minimum and maximum value, so sending
        // them for a masked column publishes exactly what the mask hides. The
        // comparison is on the **field id**, resolved once by
        // [`masked_field_ids`], so a policy naming a struct withholds the fields
        // beneath it and a policy naming a renamed column has already been
        // refused rather than silently matching nothing.
        if masked.contains(&field.id) {
            let resolved = schema
                .name_by_field_id(field.id)
                .unwrap_or(field.name.as_str());
            return Err(AppError::Forbidden(format!(
                "Policy withholds the column '{resolved}', and its statistics would name \
                 its minimum and maximum values."
            )));
        }

        ids.insert(field.id);
    }
    Ok(Some(ids))
}

/// Refuses a plan that could not be served without publishing a masked column.
///
/// # Why a plan cannot hide a partition column
///
/// For an ordinary column, gating `stats-fields` is enough: bounds are the only
/// values a plan carries. A partition column leaks twice, and neither leak can
/// be gated. Every content file carries its `partition` tuple, which the spec
/// requires and which *is* the column's value for every row in that file; and
/// Iceberg writes partition values into the object key, so
/// `…/region=EU/00000-0-….parquet` names it again in the `file-path` the plan
/// exists to hand over. Dropping the tuple leaves the path; dropping the path
/// leaves no plan.
///
/// So the plan is refused, for the reason storage access is refused for a
/// signature for a restricted table: an answer that cannot carry the restriction
/// is withheld rather than served with the restriction quietly missing. A mask
/// over any other column plans normally.
///
/// Comparison is against the partition *source* **field id**, over every spec the
/// table has, since a snapshot holds files written under specs it has evolved
/// away from. Ids rather than names because a rename must not silently drop the
/// check — see [`masked_field_ids`].
///
/// # Errors
///
/// [`AppError::Forbidden`] naming the column.
fn refuse_masked_partition_columns(
    metadata: &iceberg::spec::TableMetadata,
    masked: &HashSet<i32>,
) -> Result<()> {
    if masked.is_empty() {
        return Ok(());
    }

    // Every spec the table has ever had, by **source id**. A snapshot holds files
    // written under specs it has evolved away from, and each carries the tuple of
    // its own — and an id is the one spelling that survives a rename, which is
    // the whole reason [`masked_field_ids`] resolves rather than compares.
    for field in metadata
        .partition_specs_iter()
        .flat_map(|spec| spec.fields())
    {
        if masked.contains(&field.source_id) {
            let column = metadata
                .current_schema()
                .name_by_field_id(field.source_id)
                .map_or_else(|| format!("#{}", field.source_id), str::to_string);
            return Err(AppError::Forbidden(format!(
                "Policy withholds the column '{column}', and this table is partitioned on \
                 it. Every file in a scan plan carries its partition values, and Iceberg \
                 writes them into the object key as well, so a plan cannot be served \
                 without publishing the column. Planning is refused rather than returning \
                 what the mask exists to withhold."
            )));
        }
    }
    Ok(())
}

/// What policy permits this caller to see, as one predicate.
///
/// The matching permits' filters are OR-ed, because permits grant: a caller
/// matched by a permit allowing `region = 'EU'` and one allowing
/// `region = 'US'` sees both. `None` means unrestricted, which is also what an
/// unannotated permit produces.
///
/// # A branch this table cannot carry selects nothing
///
/// Never widened, which is why this parses with
/// [`parse_policy_predicate`](crate::predicate::parse_policy_predicate) rather
/// than the ordinary reader: a term the catalog cannot bind is *widened* in a
/// client's filter, where a superset costs time and not correctness, and
/// widening a restriction inverts it — `@row_filter("region = 'EU'")` would
/// quietly become no filter at all.
///
/// But refusing the plan is not the other option, and used to be. A broad permit
/// is the ordinary shape — `resource in Tenant::"acme"` carrying a filter on
/// `region` reaches every table in the tenant, and most have no `region` column —
/// so refusing breaks planning for most of a tenant. Worse, it is incoherent with
/// the answer the same filter already gets on the wire: `loadTable` publishes it
/// as the constant `false` and, because the table carries obligations, also sends
/// `scan-planning-mode: server`. A client that obeys that instruction was being
/// told it **must** plan here and then refused when it did.
///
/// So an unbindable branch contributes `AlwaysFalse` to the disjunction, which is
/// what [`super::restrictions`] publishes for the same branch, arrived at by the
/// same argument. Whole-branch rather than per-term, so the plan and the
/// published restriction cannot disagree about which rows are withheld: `false`
/// is the identity under OR, so other permits' branches still grant what they
/// grant, and a filter whose every branch is unbindable selects no files at all —
/// metadata readable, no rows, exactly as published.
fn policy_predicate(
    obligations: &Obligations,
    schema: &iceberg::spec::SchemaRef,
    case: CaseSensitivity,
) -> Option<iceberg::expr::Predicate> {
    let mut combined: Option<iceberg::expr::Predicate> = None;

    for filter in &obligations.row_filters {
        let predicate = parse_policy_predicate(filter, schema, case).unwrap_or_else(|reason| {
            tracing::warn!(
                reason = %reason,
                "A policy row filter cannot be bound to this table; it selects no files, \
                 matching the `false` this table's read-restrictions publish"
            );
            iceberg::expr::Predicate::AlwaysFalse
        });
        combined = Some(match combined {
            Some(existing) => existing.or(predicate),
            None => predicate,
        });
    }

    combined
}

/// The filter the client must still apply to the rows it reads — sent only
/// when policy restricts the rows.
///
/// The client's own filter conjoined with what policy permits. Without a
/// policy half there is nothing to send: the reader derives the residual from
/// the filter it planned with, as the Iceberg expressions spec recommends. Both halves are
/// needed: pruning is conservative, so a file that survives may hold rows the
/// policy filter excludes, and an engine that applied only the half it sent
/// would read them.
///
/// # The policy half is the published one, not the raw annotation
///
/// It comes from [`super::restrictions::row_filter`] — the same function that
/// builds `required-row-filter` on `loadTable` — so the two cannot disagree.
/// That matters for the branch this table cannot carry: the annotation names a
/// column this schema does not have, and handing it over raw gives a conforming
/// reader a filter it cannot apply, which the spec says it must then fail the
/// query over. The published form says `false` for that branch, which the reader
/// can apply, and which is what [`policy_predicate`] already pruned by.
fn residual_filter(
    requested: Option<&Value>,
    obligations: &Obligations,
    schema: &iceberg::spec::Schema,
) -> Option<Value> {
    // Without a policy half the residual would be the client's own filter,
    // echoed on every task. The expressions spec asks a service to omit it
    // ("Compatibility with REST catalog expressions"): a reader then derives it
    // from the filter it sent, and a large `IN` list is not repeated per task.
    let policy = super::restrictions::row_filter(schema, obligations)?;

    Some(match requested {
        Some(requested) => json!({ "type": "and", "left": requested, "right": policy }),
        None => policy,
    })
}

// ============================================================================
// Encoding a content file
// ============================================================================

/// Encodes a `DataFile` in the spec's `ContentFile` shape.
///
/// `partition_types` maps a partition spec id to the tuple type its files carry;
/// see [`partition_types`] for why the value's declared type is needed.
fn content_file_json(
    file: &DataFile,
    spec_id: i32,
    schema: &Schema,
    partition_types: &HashMap<i32, StructType>,
    stats_fields: Option<&HashSet<i32>>,
) -> Result<Value> {
    let mut out = Map::new();

    out.insert(
        "content".to_string(),
        json!(match file.content_type() {
            DataContentType::Data => "data",
            DataContentType::PositionDeletes => "position-deletes",
            DataContentType::EqualityDeletes => "equality-deletes",
        }),
    );
    out.insert("file-path".to_string(), json!(file.file_path()));
    out.insert(
        "file-format".to_string(),
        json!(file.file_format().to_string().to_lowercase()),
    );
    out.insert("spec-id".to_string(), json!(spec_id));
    out.insert(
        "partition".to_string(),
        Value::Array(partition_json(
            file.partition(),
            partition_types.get(&spec_id),
        )?),
    );
    out.insert(
        "file-size-in-bytes".to_string(),
        json!(file.file_size_in_bytes()),
    );
    out.insert("record-count".to_string(), json!(file.record_count()));

    if let Some(key_metadata) = file.key_metadata() {
        out.insert("key-metadata".to_string(), json!(to_hex(key_metadata)));
    }
    if let Some(offsets) = file.split_offsets()
        && !offsets.is_empty()
    {
        out.insert("split-offsets".to_string(), json!(offsets));
    }
    if let Some(sort_order_id) = file.sort_order_id() {
        out.insert("sort-order-id".to_string(), json!(sort_order_id));
    }
    if let Some(first_row_id) = file.first_row_id() {
        out.insert("first-row-id".to_string(), json!(first_row_id));
    }
    if let Some(equality_ids) = file.equality_ids()
        && !equality_ids.is_empty()
    {
        out.insert("equality-ids".to_string(), json!(equality_ids));
    }
    if let Some(referenced) = referenced_data_file(file) {
        out.insert("referenced-data-file".to_string(), json!(referenced));
    }
    if let Some(offset) = file.content_offset() {
        out.insert("content-offset".to_string(), json!(offset));
    }
    if let Some(size) = file.content_size_in_bytes() {
        out.insert("content-size-in-bytes".to_string(), json!(size));
    }

    // Column statistics are sent only for the fields the client named. They
    // carry the min and max value of every column they describe, so sending
    // them unasked publishes the contents of columns a mask would hide.
    if let Some(wanted) = stats_fields {
        insert_count_map(&mut out, "column-sizes", file.column_sizes(), wanted);
        insert_count_map(&mut out, "value-counts", file.value_counts(), wanted);
        insert_count_map(
            &mut out,
            "null-value-counts",
            file.null_value_counts(),
            wanted,
        );
        insert_count_map(
            &mut out,
            "nan-value-counts",
            file.nan_value_counts(),
            wanted,
        );
        insert_value_map(
            &mut out,
            "lower-bounds",
            file.lower_bounds(),
            wanted,
            schema,
        )?;
        insert_value_map(
            &mut out,
            "upper-bounds",
            file.upper_bounds(),
            wanted,
            schema,
        )?;
    }

    Ok(Value::Object(out))
}

/// Encodes what a scan task knows, for the common case where the manifests were
/// not re-read.
///
/// The spec marks statistics optional, so a task without them is complete — and
/// a client that wants them asks with `stats-fields`.
fn data_file_json_from_task(
    task: &iceberg::scan::FileScanTask,
    partition_types: &HashMap<i32, StructType>,
) -> Result<Value> {
    let mut out = Map::new();

    out.insert("content".to_string(), json!("data"));
    out.insert("file-path".to_string(), json!(task.data_file_path()));
    out.insert(
        "file-format".to_string(),
        json!(task.data_file_format().to_string().to_lowercase()),
    );
    let spec_id = task.partition_spec().map_or(0, |spec| spec.spec_id());
    out.insert("spec-id".to_string(), json!(spec_id));
    out.insert(
        "partition".to_string(),
        Value::Array(match task.partition() {
            Some(partition) => partition_json(partition, partition_types.get(&spec_id))?,
            None => Vec::new(),
        }),
    );
    out.insert(
        "file-size-in-bytes".to_string(),
        json!(task.file_size_in_bytes()),
    );
    out.insert("record-count".to_string(), json!(task.record_count()));
    if let Some(first_row_id) = task.first_row_id() {
        out.insert("first-row-id".to_string(), json!(first_row_id));
    }

    Ok(Value::Object(out))
}

/// The type of every partition tuple this snapshot's files can carry, by spec id.
///
/// # Why a partition value cannot be encoded from the literal alone
///
/// The spec serialises a value by its **declared type**, not by the shape of the
/// bytes: a `date` is `"2023-01-08"` and not the day count the literal holds, a
/// `time` and a `timestamp` are strings, a `decimal` is written with its scale,
/// and a `uuid` is a UUID string rather than sixteen bytes of hex. Every one of
/// those arrives here as `PrimitiveLiteral::Int`, `Long` or `Int128`, so a
/// literal-only encoder emits a number where a client's parser wants a string —
/// and `days(ts)` partitioning, the most common spec there is, hits it on every
/// file.
///
/// The type is a property of the **partition spec**, so it is resolved once per
/// plan and keyed by spec id: a snapshot holds files written under specs the
/// table has since evolved away from, and each carries the tuple of its own.
///
/// A spec whose source column the current schema no longer has cannot be bound,
/// and is simply absent here — [`partition_json`] then falls back to the untyped
/// form rather than failing a plan over a column nobody asked about.
fn partition_types(metadata: &TableMetadata) -> HashMap<i32, StructType> {
    let schema = metadata.current_schema();
    metadata
        .partition_specs_iter()
        .filter_map(|spec| match spec.partition_type(schema) {
            Ok(fields) => Some((spec.spec_id(), fields)),
            Err(e) => {
                tracing::debug!(
                    spec_id = spec.spec_id(),
                    error = %e,
                    "a partition spec cannot be bound to the current schema; its files' \
                     partition values are encoded from the literal alone"
                );
                None
            }
        })
        .collect()
}

/// Encodes partition values as the spec's ordered list of primitive values.
///
/// `fields` is the partition tuple's declared type — see [`partition_types`] for
/// why the literal is not enough on its own.
fn partition_json(partition: &Struct, fields: Option<&StructType>) -> Result<Vec<Value>> {
    let declared = fields.map(StructType::fields).unwrap_or_default();

    partition
        .iter()
        .enumerate()
        .map(|(index, literal)| match (literal, declared.get(index)) {
            (None, _) => Ok(Value::Null),
            (Some(literal), Some(field)) => literal
                .clone()
                .try_into_json(&field.field_type)
                .map_err(AppError::from),
            (Some(literal), None) => literal_json(literal),
        })
        .collect()
}

/// Encodes one literal whose declared type could not be resolved.
///
/// The fallback for the case [`partition_types`] describes. Correct for every
/// type whose single-value form *is* its natural JSON — numbers, strings,
/// booleans — and hex for the binary ones; the temporal and decimal types are
/// the ones it cannot get right, which is why it is a fallback and not the path.
fn literal_json(literal: &iceberg::spec::Literal) -> Result<Value> {
    use iceberg::spec::{Literal, PrimitiveLiteral};

    let Literal::Primitive(primitive) = literal else {
        return Err(AppError::Internal(
            "a partition value is not a primitive".to_string(),
        ));
    };

    Ok(match primitive {
        PrimitiveLiteral::Boolean(v) => json!(v),
        PrimitiveLiteral::Int(v) => json!(v),
        PrimitiveLiteral::Long(v) => json!(v),
        PrimitiveLiteral::Float(v) => json!(v.0),
        PrimitiveLiteral::Double(v) => json!(v.0),
        PrimitiveLiteral::String(v) => json!(v),
        PrimitiveLiteral::Binary(v) => json!(to_hex(v)),
        PrimitiveLiteral::Int128(v) => json!(v.to_string()),
        PrimitiveLiteral::UInt128(v) => json!(v.to_string()),
        other => {
            return Err(AppError::Internal(format!(
                "unsupported partition value: {other:?}"
            )));
        }
    })
}

/// Inserts a `CountMap`, restricted to the fields the client asked about.
fn insert_count_map(
    out: &mut Map<String, Value>,
    name: &str,
    values: &HashMap<i32, u64>,
    wanted: &HashSet<i32>,
) {
    let mut keys: Vec<i32> = values
        .keys()
        .copied()
        .filter(|id| wanted.contains(id))
        .collect();
    if keys.is_empty() {
        return;
    }
    keys.sort_unstable();

    let counts: Vec<Value> = keys.iter().map(|id| json!(values[id])).collect();
    out.insert(name.to_string(), json!({ "keys": keys, "values": counts }));
}

/// Inserts a `ValueMap`, restricted to the fields the client asked about.
fn insert_value_map(
    out: &mut Map<String, Value>,
    name: &str,
    values: &HashMap<i32, Datum>,
    wanted: &HashSet<i32>,
    schema: &Schema,
) -> Result<()> {
    let mut keys: Vec<i32> = values
        .keys()
        .copied()
        .filter(|id| wanted.contains(id))
        .collect();
    if keys.is_empty() {
        return Ok(());
    }
    keys.sort_unstable();

    let mut encoded = Vec::with_capacity(keys.len());
    for id in &keys {
        let datum = &values[id];
        let field_type = schema
            .field_by_id(*id)
            .map(|field| field.field_type.as_ref().clone())
            .unwrap_or_else(|| Type::Primitive(datum.data_type().clone()));
        encoded.push(
            iceberg::spec::Literal::from(datum.clone())
                .try_into_json(&field_type)
                .map_err(AppError::from)?,
        );
    }

    out.insert(name.to_string(), json!({ "keys": keys, "values": encoded }));
    Ok(())
}

/// Lowercase hex, which is how the spec serialises a binary single value.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{Literal, NestedField, PrimitiveType, Schema};

    /// A v3 file's first row id is how a reader derives `_row_id`, and a
    /// restricted caller can only read through a plan. The default path builds
    /// the file from the scan task, the stats path from the manifest entry, and
    /// both must describe the same file the same way.
    #[test]
    fn the_default_path_carries_the_first_row_id() {
        fn task(first_row_id: Option<i64>) -> iceberg::scan::FileScanTask {
            let schema = Schema::builder()
                .with_fields(vec![
                    NestedField::required(1, "id", Type::Primitive(PrimitiveType::Long)).into(),
                ])
                .build()
                .unwrap();
            iceberg::scan::FileScanTask::builder()
                .with_file_size_in_bytes(10)
                .with_start(0)
                .with_length(10)
                .with_record_count(Some(5))
                .with_first_row_id(first_row_id)
                .with_data_file_path("memory://wh/db/t/data/a.parquet".to_string())
                .with_data_file_format(iceberg::spec::DataFileFormat::Parquet)
                .with_schema(schema.into())
                .with_project_field_ids(vec![1])
                .with_case_sensitive(true)
                .build()
                .unwrap()
        }

        let with = data_file_json_from_task(&task(Some(1000)), &HashMap::new()).unwrap();
        assert_eq!(with["first-row-id"], json!(1000), "{with}");

        let without = data_file_json_from_task(&task(None), &HashMap::new()).unwrap();
        assert!(without.get("first-row-id").is_none(), "{without}");
    }

    /// A table partitioned on a date, a timestamp and a decimal — the three
    /// types whose JSON form is not the shape of the literal that carries them.
    /// Metadata carrying exactly this schema and no partitioning, for the mask
    /// tests — which are about names and ids, not about layout.
    fn metadata_with(schema: Schema) -> TableMetadata {
        iceberg::spec::TableMetadataBuilder::new(
            schema,
            iceberg::spec::UnboundPartitionSpec::builder().build(),
            iceberg::spec::SortOrder::unsorted_order(),
            "memory://wh/db/t".to_string(),
            iceberg::spec::FormatVersion::V2,
            HashMap::new(),
        )
        .expect("metadata builds")
        .build()
        .expect("metadata builds")
        .metadata
    }

    /// Metadata whose *current* schema is `now` and whose history also holds
    /// `before` — a table that has been through a schema change.
    fn metadata_after_change(before: Schema, now: Schema) -> TableMetadata {
        iceberg::spec::TableMetadataBuilder::new(
            before,
            iceberg::spec::UnboundPartitionSpec::builder().build(),
            iceberg::spec::SortOrder::unsorted_order(),
            "memory://wh/db/t".to_string(),
            iceberg::spec::FormatVersion::V2,
            HashMap::new(),
        )
        .expect("metadata builds")
        .add_current_schema(now)
        .expect("schema evolves")
        .build()
        .expect("metadata builds")
        .metadata
    }

    fn metadata() -> TableMetadata {
        let schema = Schema::builder()
            .with_fields(vec![
                NestedField::optional(1, "d", Type::Primitive(PrimitiveType::Date)).into(),
                NestedField::optional(2, "ts", Type::Primitive(PrimitiveType::Timestamp)).into(),
                NestedField::optional(
                    3,
                    "amount",
                    Type::Primitive(PrimitiveType::Decimal {
                        precision: 9,
                        scale: 2,
                    }),
                )
                .into(),
            ])
            .build()
            .expect("schema builds");

        let spec = iceberg::spec::UnboundPartitionSpec::builder()
            .add_partition_field(1, "d".to_string(), iceberg::spec::Transform::Identity)
            .expect("partition field")
            .add_partition_field(2, "ts".to_string(), iceberg::spec::Transform::Identity)
            .expect("partition field")
            .add_partition_field(3, "amount".to_string(), iceberg::spec::Transform::Identity)
            .expect("partition field")
            .build();

        iceberg::spec::TableMetadataBuilder::new(
            schema,
            spec,
            iceberg::spec::SortOrder::unsorted_order(),
            "memory://wh/db/t".to_string(),
            iceberg::spec::FormatVersion::V2,
            HashMap::new(),
        )
        .expect("metadata builds")
        .build()
        .expect("metadata builds")
        .metadata
    }

    /// The tuple a file written under that spec carries: a day count, a
    /// microsecond count, and an unscaled integer.
    fn tuple() -> Struct {
        Struct::from_iter([
            Some(Literal::Primitive(PrimitiveLiteral::Int(19_723))),
            Some(Literal::Primitive(PrimitiveLiteral::Long(
                1_704_067_200_000_000,
            ))),
            Some(Literal::Primitive(PrimitiveLiteral::Int128(1_420))),
        ])
    }

    /// The bug this encoding exists to avoid: the spec serialises a partition
    /// value by its **declared type**, so a `date` is `"2024-01-01"` and not the
    /// day count the literal holds. Encoding from the literal alone emits a
    /// number where every client's parser wants a string — and `days(ts)`
    /// partitioning hits it on every file of every table.
    #[test]
    fn partition_values_are_encoded_by_their_declared_type() {
        let metadata = metadata();
        let types = partition_types(&metadata);
        let spec_id = metadata.default_partition_spec_id();

        let encoded = partition_json(&tuple(), types.get(&spec_id)).expect("encodes");

        assert_eq!(encoded[0], json!("2024-01-01"), "a date is a date string");
        assert_eq!(
            encoded[1],
            json!("2024-01-01T00:00:00"),
            "a timestamp is a timestamp string"
        );
        assert_eq!(
            encoded[2],
            json!("14.20"),
            "a decimal carries its scale, not the unscaled integer"
        );
    }

    /// The fallback, for a spec that cannot be bound to the current schema. It
    /// is wrong for exactly the types above, which is why it is a fallback and
    /// not the path — but a plan for the columns nobody asked about is better
    /// than no plan at all.
    #[test]
    fn an_unbindable_spec_falls_back_to_the_literal() {
        let encoded = partition_json(&tuple(), None).expect("encodes");
        assert_eq!(encoded[0], json!(19_723));
    }

    /// A null partition value stays null whichever path encodes it.
    #[test]
    fn a_null_partition_value_is_null() {
        let metadata = metadata();
        let types = partition_types(&metadata);
        let tuple = Struct::from_iter([None, None, None]);

        let encoded = partition_json(&tuple, types.get(&metadata.default_partition_spec_id()))
            .expect("encodes");
        assert_eq!(encoded, vec![Value::Null, Value::Null, Value::Null]);
    }

    /// Every spec the table has ever had, not only the default: a snapshot holds
    /// files written under specs it has since evolved away from, and each
    /// carries the tuple of its own.
    #[test]
    fn every_partition_spec_is_resolved_not_only_the_default() {
        let metadata = metadata();
        let types = partition_types(&metadata);
        assert_eq!(types.len(), metadata.partition_specs_iter().len());
    }

    /// Iceberg *renders* a nested field as `user.ssn`, and nothing stops a table
    /// having a top-level column literally called `user.ssn` beside a struct
    /// called `user`. Ancestry inferred from the dotted name cannot tell them
    /// apart, and got it wrong in the disclosing direction: masking both `user`
    /// and `user.ssn` published a projection for `user` only, because `user.ssn`
    /// looked like a field inside it — so the column the policy named by hand
    /// came back unmasked.
    #[test]
    fn a_dotted_column_name_is_not_a_child_of_the_column_it_is_prefixed_by() {
        let schema = Schema::builder()
            .with_fields(vec![
                NestedField::required(
                    1,
                    "user",
                    Type::Struct(iceberg::spec::StructType::new(vec![
                        NestedField::optional(2, "id", Type::Primitive(PrimitiveType::Long)).into(),
                    ])),
                )
                .into(),
                // A top-level column whose *name* contains a dot.
                NestedField::optional(3, "user.ssn", Type::Primitive(PrimitiveType::String)).into(),
            ])
            .build()
            .expect("schema builds");

        let parents = parent_ids(&schema);
        assert_eq!(
            parents.get(&2),
            Some(&1),
            "the nested field really is inside the struct"
        );
        assert_eq!(
            parents.get(&3),
            None,
            "the dotted top-level column is nobody's child"
        );

        let masked = HashSet::from([1, 3]);
        let projections = super::super::restrictions::read_restrictions(
            &schema,
            &Obligations {
                row_filters: Vec::new(),
                column_masks: vec![crate::auth::Mask::columns([
                    "user".to_string(),
                    "user.ssn".to_string(),
                ])],
            },
            &masked,
        )
        .expect("restrictions build")
        .expect("some restrictions");

        let ids: HashSet<i32> = projections
            .required_column_projections
            .iter()
            .map(|projection| projection.field_id)
            .collect();
        assert_eq!(
            ids,
            HashSet::from([1, 3]),
            "both masked columns are published; neither swallows the other"
        );
    }

    /// A broad permit's filter naming a column *this* table does not have is the
    /// ordinary shape, not an error: `resource in Tenant::"acme"` with a filter
    /// on `region` reaches every table in the tenant and most have no `region`.
    ///
    /// It must select **no files**, and — this is the part that used to be
    /// wrong — it must select no files rather than refusing the plan. Such a
    /// table carries obligations, so its `loadTable` sends
    /// `scan-planning-mode: server`; refusing here told a conforming client it
    /// *must* plan through this endpoint and then denied it when it did.
    #[test]
    fn a_policy_filter_this_table_cannot_carry_selects_nothing() {
        let schema = std::sync::Arc::new(nested_schema());
        let obligations = Obligations {
            row_filters: vec![json!({
                "type": "eq",
                "term": "region",
                "value": "EU",
            })],
            column_masks: Vec::new(),
        };

        let predicate = policy_predicate(&obligations, &schema, CaseSensitivity::Sensitive);
        assert_eq!(
            predicate,
            Some(iceberg::expr::Predicate::AlwaysFalse),
            "an unbindable branch denies every row instead of refusing the plan"
        );
    }

    /// One unbindable branch must not take the others with it: permits grant, so
    /// the filters are OR-ed and `false` is the identity of that union.
    #[test]
    fn an_unbindable_branch_does_not_void_the_branches_beside_it() {
        let schema = std::sync::Arc::new(nested_schema());
        let obligations = Obligations {
            row_filters: vec![
                json!({ "type": "eq", "term": "region", "value": "EU" }),
                json!({ "type": "eq", "term": "amount", "value": 7 }),
            ],
            column_masks: Vec::new(),
        };

        let predicate = policy_predicate(&obligations, &schema, CaseSensitivity::Sensitive)
            .expect("a predicate");
        assert_ne!(
            predicate,
            iceberg::expr::Predicate::AlwaysFalse,
            "the bindable branch still grants what it grants"
        );
        assert_ne!(
            predicate,
            iceberg::expr::Predicate::AlwaysTrue,
            "and the unbindable one is never widened away"
        );
    }

    /// The plan prunes by the same filter `loadTable` publishes. Two functions
    /// answering this differently is how a caller is told to apply one
    /// restriction while the server enforced another.
    #[test]
    fn the_residual_is_the_filter_load_table_publishes() {
        let schema = nested_schema();
        let obligations = Obligations {
            row_filters: vec![json!({ "type": "eq", "term": "region", "value": "EU" })],
            column_masks: Vec::new(),
        };

        let residual = residual_filter(None, &obligations, &schema).expect("a residual");
        assert_eq!(
            residual,
            Value::Bool(false),
            "the residual carries the published form, which a reader can apply — not the \
             raw annotation, which names a column this table does not have and which a \
             conforming reader would have to fail the query over"
        );
        assert_eq!(
            residual,
            super::super::restrictions::row_filter(&schema, &obligations).expect("published"),
            "and it is literally the same function"
        );
    }

    /// An unrestricted caller's residual would be its own filter, echoed once
    /// per task. The expressions spec asks a service to omit it, so a reader
    /// derives it from the filter it sent — and a large `IN` list is not
    /// repeated across thousands of tasks.
    #[test]
    fn an_unrestricted_residual_is_omitted() {
        let schema = nested_schema();
        let requested = json!({ "type": "eq", "term": "amount", "value": 7 });

        assert_eq!(
            residual_filter(Some(&requested), &Obligations::default(), &schema),
            None,
            "nothing policy-relevant is carried, so nothing is sent"
        );
    }

    /// A restricted caller's residual is where the policy half reaches a
    /// cooperating engine, so it stays — the client's filter `and` the
    /// published one.
    #[test]
    fn a_restricted_residual_keeps_the_client_filter() {
        let schema = nested_schema();
        let requested = json!({ "type": "eq", "term": "amount", "value": 7 });
        let obligations = Obligations {
            row_filters: vec![json!({ "type": "eq", "term": "amount", "value": 1 })],
            column_masks: Vec::new(),
        };

        let residual = residual_filter(Some(&requested), &obligations, &schema).expect("kept");
        assert_eq!(residual["type"], "and");
        assert_eq!(residual["left"], requested);
        assert_eq!(
            residual["right"],
            super::super::restrictions::row_filter(&schema, &obligations).expect("published")
        );
    }

    fn nested_schema() -> Schema {
        Schema::builder()
            .with_fields(vec![
                NestedField::required(
                    1,
                    "user",
                    Type::Struct(iceberg::spec::StructType::new(vec![
                        NestedField::optional(2, "ssn", Type::Primitive(PrimitiveType::String))
                            .into(),
                    ])),
                )
                .into(),
                NestedField::optional(3, "amount", Type::Primitive(PrimitiveType::Long)).into(),
            ])
            .build()
            .expect("schema builds")
    }

    /// A `@column_mask` names a column by its **full** path, so the check has to
    /// resolve one. `NestedField::name` is the leaf, so comparing it asks
    /// whether `ssn` is masked when the policy said `user.ssn` — and the
    /// statistics of a masked nested column, which are its minimum and maximum
    /// value, would be published.
    #[test]
    fn statistics_for_a_masked_nested_column_are_refused() {
        let schema = nested_schema();
        let obligations = Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns(["user.ssn".to_string()])],
        };

        let metadata = metadata_with(schema);
        let masked = masked_field_ids(&metadata, &obligations).expect("the mask resolves");
        let refused = stats_field_ids(
            Some(&["user.ssn".to_string()]),
            metadata.current_schema(),
            CaseSensitivity::Sensitive,
            &masked,
        );
        assert!(
            matches!(refused, Err(AppError::Forbidden(_))),
            "statistics for a masked nested column must be refused, got {refused:?}"
        );
    }

    /// And the mask must not reach a *different* column that happens to share
    /// the leaf name.
    #[test]
    fn a_mask_on_a_nested_column_does_not_withhold_an_unrelated_one() {
        let schema = nested_schema();
        let obligations = Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns(["user.ssn".to_string()])],
        };

        let metadata = metadata_with(schema);
        let current = metadata.current_schema();
        let masked = masked_field_ids(&metadata, &obligations).expect("the mask resolves");
        let allowed = stats_field_ids(
            Some(&["amount".to_string()]),
            current,
            CaseSensitivity::Sensitive,
            &masked,
        )
        .expect("an unmasked column is served");
        let amount = current.field_id_by_name("amount").expect("amount exists");
        assert_eq!(allowed, Some(HashSet::from([amount])));
    }

    /// The defect this resolver exists for. A `@column_mask` names a column; a
    /// `commitTable` may rename one. Before masks were resolved to ids, the stale
    /// name matched nothing and the statistics of the renamed column — its
    /// minimum and maximum value — were served, while
    /// [`Obligations::is_empty`] still reported the table restricted and so still
    /// refused a credential. Fail-closed for delegation, fail-open for
    /// disclosure, from one annotation.
    #[test]
    fn a_mask_naming_a_renamed_column_refuses_rather_than_withholding_nothing() {
        // The schema the policy was written against.
        let original = nested_schema();

        // `user.ssn` has been renamed to `user.tax_id`; the policy still says `ssn`.
        let renamed = Schema::builder()
            .with_fields(vec![
                NestedField::required(
                    1,
                    "user",
                    Type::Struct(iceberg::spec::StructType::new(vec![
                        NestedField::optional(2, "tax_id", Type::Primitive(PrimitiveType::String))
                            .into(),
                    ])),
                )
                .into(),
                NestedField::optional(3, "amount", Type::Primitive(PrimitiveType::Long)).into(),
            ])
            .build()
            .expect("schema builds");

        let obligations = Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns(["user.ssn".to_string()])],
        };

        let resolved = masked_field_ids(&metadata_after_change(original, renamed), &obligations);
        assert!(
            matches!(resolved, Err(AppError::Forbidden(_))),
            "a mask that resolves to no column must refuse, got {resolved:?}"
        );
    }

    /// The other half of the same question, and the one that makes the schema
    /// history necessary. A broad permit carrying `@column_mask("ssn")` reaches
    /// every table in a tenant, and most have no `ssn` — there is nothing to
    /// withhold and nothing is disclosed. Refusing here would break the ordinary
    /// way to say "mask `ssn` wherever it appears".
    #[test]
    fn a_mask_for_a_column_this_table_never_had_is_skipped() {
        let schema = nested_schema();
        let obligations = Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns([
                "ssn_of_some_other_table".to_string()
            ])],
        };

        let masked = masked_field_ids(&metadata_with(schema), &obligations)
            .expect("a mask this table never had is not an error");
        assert!(
            masked.is_empty(),
            "nothing here to withhold, got {masked:?}"
        );
    }

    /// A mask on a struct withholds what is under it. Comparing dotted names
    /// never did this: `user` and `user.ssn` are different strings, so masking
    /// the struct published the statistics of every field inside it.
    #[test]
    fn a_mask_on_a_struct_withholds_its_nested_fields() {
        let schema = nested_schema();
        let obligations = Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns(["user".to_string()])],
        };

        let metadata = metadata_with(schema);
        let current = metadata.current_schema();
        let masked = masked_field_ids(&metadata, &obligations).expect("the mask resolves");

        let struct_id = current.field_id_by_name("user").expect("user exists");
        let nested_id = current
            .field_id_by_name("user.ssn")
            .expect("user.ssn exists");
        assert!(masked.contains(&struct_id), "the struct itself is masked");
        assert!(
            masked.contains(&nested_id),
            "the field beneath a masked struct is masked too, got {masked:?}"
        );

        let refused = stats_field_ids(
            Some(&["user.ssn".to_string()]),
            current,
            CaseSensitivity::Sensitive,
            &masked,
        );
        assert!(
            matches!(refused, Err(AppError::Forbidden(_))),
            "statistics under a masked struct must be refused, got {refused:?}"
        );
    }

    /// An unrelated sibling is still served — the prefix match is on a path
    /// segment boundary, so `user` must not swallow a top-level `username`.
    #[test]
    fn a_masked_struct_does_not_swallow_a_similarly_named_sibling() {
        let schema = Schema::builder()
            .with_fields(vec![
                NestedField::required(
                    1,
                    "user",
                    Type::Struct(iceberg::spec::StructType::new(vec![
                        NestedField::optional(2, "ssn", Type::Primitive(PrimitiveType::String))
                            .into(),
                    ])),
                )
                .into(),
                NestedField::optional(3, "username", Type::Primitive(PrimitiveType::String)).into(),
            ])
            .build()
            .expect("schema builds");

        let obligations = Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns(["user".to_string()])],
        };

        let metadata = metadata_with(schema);
        let current = metadata.current_schema();
        let masked = masked_field_ids(&metadata, &obligations).expect("the mask resolves");
        let sibling = current
            .field_id_by_name("username")
            .expect("username exists");
        assert!(
            !masked.contains(&sibling),
            "`username` is not under `user`, got {masked:?}"
        );
    }
    fn signing_config() -> super::super::sign::SigningEndpointConfig {
        super::super::sign::SigningEndpointConfig {
            enabled: true,
            url_style: Some(super::super::sign::UrlStyle::Auto),
            endpoint_host: None,
            endpoint_tls: true,
            fallback_region: None,
            presign_ttl: std::time::Duration::from_secs(900),
        }
    }

    /// The ordinary case: a data file under the table gets a URL to be signed at.
    #[test]
    fn a_planned_file_inside_the_table_resolves_to_a_url() {
        let uri = planned_file_uri(
            "s3://wh/db/events",
            "s3://wh/db/events/data/00000-0-abc.parquet",
            "eu-west-1",
            &signing_config(),
        )
        .expect("inside the table");
        assert_eq!(
            uri,
            "https://wh.s3.eu-west-1.amazonaws.com/db/events/data/00000-0-abc.parquet"
        );
    }

    /// A manifest is written by an engine, so a path inside one is untrusted input
    /// — the same input a purge already refuses to follow outside the table. A
    /// pre-signed URL for it would be that hole with a signature on it.
    #[test]
    fn a_planned_file_outside_the_table_is_refused() {
        for path in [
            "s3://wh/db/other/data/f.parquet",
            "s3://wh/db/events-evil/data/f.parquet",
            "s3://other-bucket/db/events/data/f.parquet",
        ] {
            let refused =
                planned_file_uri("s3://wh/db/events", path, "eu-west-1", &signing_config());
            assert!(
                matches!(refused, Err(AppError::Internal(_))),
                "{path} is outside the table and must be refused, got {refused:?}"
            );
        }
    }

    /// A restricted table on storage with no pre-signed form is planned and not
    /// delegated, and says which it is rather than failing opaquely.
    #[test]
    fn a_file_with_no_presigned_form_is_not_supported() {
        let refused = planned_file_uri(
            "gs://wh/db/events",
            "gs://wh/db/events/data/f.parquet",
            "eu-west-1",
            &signing_config(),
        );
        assert!(
            matches!(refused, Err(AppError::NotSupported(_))),
            "got {refused:?}"
        );
    }

    // ------------------------------------------------------------------------
    // Delete files keep naming the data file they delete from
    // ------------------------------------------------------------------------

    const DATA: &str = "s3://wh/db/events/data/00000-0-abc.parquet";

    fn delete_file(
        content: DataContentType,
        referenced: Option<&str>,
        bounds: Option<(&str, &str)>,
    ) -> DataFile {
        let mut builder = iceberg::spec::DataFileBuilder::default();
        builder
            .content(content)
            .file_path("s3://wh/db/events/data/delete-0.parquet".to_string())
            .file_format(iceberg::spec::DataFileFormat::Parquet)
            .record_count(3)
            .file_size_in_bytes(100)
            .referenced_data_file(referenced.map(str::to_string));
        if let Some((lower, upper)) = bounds {
            builder
                .lower_bounds(HashMap::from([(
                    POSITION_DELETE_FILE_PATH,
                    Datum::string(lower),
                )]))
                .upper_bounds(HashMap::from([(
                    POSITION_DELETE_FILE_PATH,
                    Datum::string(upper),
                )]));
        }
        builder.build().expect("delete file builds")
    }

    fn encode(file: &DataFile) -> Value {
        let schema = Schema::builder().build().expect("empty schema");
        content_file_json(file, 0, &schema, &HashMap::new(), None).expect("encodes")
    }

    /// A deletion vector cannot be applied without the file it belongs to, and a
    /// position delete is matched against a data file by its location. Both are
    /// carried as the manifest stores them.
    #[test]
    fn a_delete_file_carries_the_data_file_it_references() {
        let encoded = encode(&delete_file(
            DataContentType::PositionDeletes,
            Some(DATA),
            None,
        ));
        assert_eq!(encoded["referenced-data-file"], json!(DATA), "{encoded}");
    }

    /// Writers that predate the field still write file-scoped deletes, and their
    /// `file_path` bounds say so: lower equal to upper means every row deletes
    /// from one file — the spec's own definition of the field.
    #[test]
    fn a_file_scoped_position_delete_is_recognised_from_its_bounds() {
        let encoded = encode(&delete_file(
            DataContentType::PositionDeletes,
            None,
            Some((DATA, DATA)),
        ));
        assert_eq!(encoded["referenced-data-file"], json!(DATA), "{encoded}");
    }

    /// A partition-scoped delete names several files, and naming one of them
    /// would hide the rest of its deletes from a reader that trusts the field.
    #[test]
    fn a_partition_scoped_position_delete_names_no_single_file() {
        let encoded = encode(&delete_file(
            DataContentType::PositionDeletes,
            None,
            Some((DATA, "s3://wh/db/events/data/zzz.parquet")),
        ));
        assert!(encoded.get("referenced-data-file").is_none(), "{encoded}");
    }

    fn plan_with(delete: &DataFile) -> CompletedPlan {
        let mut data = Map::new();
        data.insert("content".to_string(), json!("data"));
        data.insert("file-path".to_string(), json!(DATA));
        CompletedPlan {
            status: "completed",
            plan_id: "p".to_string(),
            delete_files: vec![encode(delete)],
            file_scan_tasks: vec![json!({
                "data-file": Value::Object(data),
                "delete-file-references": [0],
            })],
        }
    }

    /// The property the pre-signed plan must keep: after every `file-path` has
    /// become a URL, each delete attached to a task still names that task's data
    /// file by the location its rows were written against. Without it a reader
    /// matches nothing and returns rows that were deleted — erased ones included.
    #[test]
    fn a_presigned_plan_keeps_every_position_delete_matchable() {
        let mut plan = plan_with(&delete_file(
            DataContentType::PositionDeletes,
            None,
            Some((DATA, DATA)),
        ));
        require_attachable_deletes(&plan).expect("a file-scoped delete is attachable");

        for file in planned_files_mut(&mut plan) {
            let path = file["file-path"].as_str().unwrap().to_string();
            file["file-path"] = json!(format!("https://signed.example/{path}?X-Amz-Signature=x"));
        }

        let task = &plan.file_scan_tasks[0];
        assert!(
            task["data-file"]["file-path"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );
        for index in task["delete-file-references"].as_array().unwrap() {
            let delete = &plan.delete_files[usize::try_from(index.as_u64().unwrap()).unwrap()];
            assert!(
                delete["file-path"]
                    .as_str()
                    .unwrap()
                    .starts_with("https://")
            );
            assert_eq!(
                delete["referenced-data-file"],
                json!(DATA),
                "the delete must still name the data file's original location: {delete}"
            );
        }
    }

    /// A delete that names several files cannot be attached to a URL, so a
    /// pre-signed plan carrying one is refused rather than returning its rows.
    /// An equality delete names no file and needs nothing.
    #[test]
    fn a_presigned_plan_refuses_a_delete_it_cannot_attach() {
        let partition_scoped = plan_with(&delete_file(
            DataContentType::PositionDeletes,
            None,
            Some((DATA, "s3://wh/db/events/data/zzz.parquet")),
        ));
        let refused = require_attachable_deletes(&partition_scoped);
        assert!(
            matches!(refused, Err(AppError::NotSupported(_))),
            "got {refused:?}"
        );

        let unbounded = plan_with(&delete_file(DataContentType::PositionDeletes, None, None));
        assert!(require_attachable_deletes(&unbounded).is_err());

        let equality = plan_with(&delete_file(DataContentType::EqualityDeletes, None, None));
        require_attachable_deletes(&equality).expect("an equality delete names no file");
    }
}

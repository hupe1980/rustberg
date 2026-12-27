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
//! # When a plan enforces
//!
//! Planning only **selects**: a client holding a credential can fetch a file no
//! plan named. A restricted table is refused a credential and a signature, so
//! the pre-signed URLs its plan carries are the caller's only way in — and they
//! name exactly the files policy permits. Rows inside a permitted file are still
//! the reader's to filter, which is what the residual and the
//! `rustberg-enforcement` grade say.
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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures::{StreamExt, TryStreamExt};
use iceberg::expr::Predicate;
use iceberg::scan::{FileScanTask, FileScanTaskDeleteFile};
use iceberg::spec::{
    DataContentType, DataFile, DataFileBuilder, Datum, ManifestContentType, ManifestStatus,
    PrimitiveLiteral, Schema, Struct, TableMetadata, Type,
};
use iceberg::table::Table;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::extract::{Json, TablePath};
use super::guard::{self, Target};
use super::restrictions::RowFilter;
use crate::app::AppState;
use crate::auth::{Action, AuthenticatedPrincipal, Obligations, RequestFacts};
use crate::error::{AppError, Result};
use crate::predicate::{CaseSensitivity, ColumnHistory, Filter, ScanSchema, single_value_json};

/// Most files one plan may return.
///
/// A plan is one response, so an unbounded scan is an unbounded body. Past this
/// the request is refused with a message naming the bound, rather than
/// truncated: a silently short plan is a query that quietly reads less than it
/// asked for.
const MAX_TASKS: usize = 25_000;

/// Most bytes one plan may repeat across its tasks.
///
/// The spec sends the residual filter and the delete references with every task,
/// so a long `in` list or a table with many global deletes multiplies by the
/// number of files, where [`MAX_TASKS`] alone allows gigabytes.
const MAX_REPEATED_BYTES: usize = 64 * 1024 * 1024;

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
    file_scan_tasks: Vec<PlannedTask>,
}

/// `FileScanTask`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
struct PlannedTask {
    data_file: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    delete_file_references: Vec<usize>,
    /// The same on every task, and held once.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_shared"
    )]
    residual_filter: Option<Arc<Value>>,
}

fn serialize_shared<S: serde::Serializer>(
    value: &Option<Arc<Value>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    value.as_deref().serialize(serializer)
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
    let presigned =
        presign_planned_files(&state, &authorized, table.namespace(), &loaded, &mut tasks).await?;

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
    namespace: &iceberg::NamespaceIdent,
    table: &Table,
    plan: &mut CompletedPlan,
) -> Result<usize> {
    if authorized.obligations.is_empty() || !state.signing.enabled {
        return Ok(0);
    }

    let location = table.metadata().location().to_string();
    if !super::sign::signs_for(state, namespace, &location).await {
        return Ok(0);
    }

    let ttl = state.signing.presign_ttl;
    let region = state.signing.region.as_str();

    require_attachable_deletes(plan)?;

    let mut signed_count = 0;
    for file in planned_files_mut(plan) {
        let Some(path) = file.get("file-path").and_then(Value::as_str) else {
            continue;
        };

        let uri = planned_file_uri(&location, path, region, &state.signing)?;
        let signed = state
            .request_signer
            .presign_get(&uri, region, ttl)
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
        .map(|task| &mut task.data_file)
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

    // Governs the names the *client* sent. What policy means by a name does not
    // depend on how the client asks.
    let case = CaseSensitivity::from_flag(request.case_sensitive);

    let columns = ColumnHistory::from(metadata);
    let masked = masked_field_ids(&columns, obligations);
    refuse_masked_partition_columns(metadata, &columns, &masked)?;

    // Validated before the empty-table shortcut below. A malformed filter must
    // be a `400` whether or not the table happens to hold data yet: accepting
    // one today and refusing it after the first commit is the worst possible
    // moment to find out.
    let requested = request
        .filter
        .as_ref()
        .map(|json| Filter::request(json, &schema, case))
        .transpose()
        .map_err(AppError::from)?;
    if let Some(filter) = &requested {
        refuse_masked_filter(filter, &columns, &masked)?;
    }
    validate_select(request.select.as_deref(), &schema, case)?;
    let stats_fields = stats_field_ids(request.stats_fields.as_deref(), &schema, case, &masked)?;

    let policy = RowFilter::bind(&columns, obligations);
    // The residual carries the policy filter too, or a cooperating engine
    // applies only half of what the plan was built from — and the half it drops
    // is the one policy cares about.
    let residual = residual_filter(request.filter.as_ref(), policy.as_ref()).map(Arc::new);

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

    // `iceberg` binds a filter to the snapshot's own schema, by name. Both halves
    // are written for that schema, from field ids, so a column renamed since the
    // snapshot still prunes by its own bounds and by no other's.
    let written = snapshot.schema(metadata).map_err(AppError::from)?;
    let readable = ScanSchema::new(&written, metadata);
    let predicates = [
        requested.map(|filter| filter.widened_predicate(&readable)),
        policy.map(|filter| filter.predicate(&readable)),
    ];
    refuse_unscoped_equality_deletes(table, snapshot).await?;

    // `select` is not passed on: a content file is described whole, so a
    // projection could only make the scan refuse a column newer than the
    // snapshot.
    let mut scan = table
        .scan()
        .snapshot_id(snapshot.snapshot_id())
        .with_case_sensitive(true)
        .select_all();
    if let Some(filter) = predicates.into_iter().flatten().reduce(Predicate::and) {
        scan = scan.with_filter(filter);
    }

    // One more than the limit, and no further. Collecting the whole stream and
    // then measuring it would make an unbounded scan an unbounded allocation —
    // the refusal would arrive only after the memory it exists to avoid had
    // already been taken.
    let tasks: Vec<FileScanTask> = scan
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

    let references: usize = tasks.iter().map(|task| task.deletes().len()).sum();
    let residual_bytes = residual
        .as_ref()
        .map_or(0, |filter| filter.to_string().len());
    // An index and its comma, up to 100 000 delete files.
    let repeated = residual_bytes * tasks.len() + references * 6;
    if repeated > MAX_REPEATED_BYTES {
        return Err(AppError::BadRequest(format!(
            "This scan plans {} files, and every one of them repeats the filter and its \
             delete files: {} MB, over this catalog's limit of {} MB for one response. \
             Shorten the filter, narrow it to fewer files, or compact the table's deletes.",
            tasks.len(),
            repeated / (1024 * 1024),
            MAX_REPEATED_BYTES / (1024 * 1024),
        )));
    }

    // Statistics are sent only for the fields the client named, and delete files
    // have to be described in full — both need the manifest entry rather than
    // the scan task, so the manifests are re-read only when one of them applies.
    //
    // Ordered, because two identical requests must produce identical responses,
    // or a client that caches or diffs a plan sees churn that is not in the
    // table.
    let deletes: BTreeSet<ContentKey> = tasks
        .iter()
        .flat_map(|task| task.deletes().iter().map(ContentKey::of_delete))
        .collect();
    let mut wanted: HashSet<ContentKey> = deletes.iter().cloned().collect();
    if stats_fields.is_some() {
        wanted.extend(
            tasks
                .iter()
                .map(|task| ContentKey::of_path(task.data_file_path())),
        );
    }
    let files = read_manifest_files(table, snapshot, &wanted, stats_fields.is_some()).await?;

    let encoder = Encoder {
        schema: &schema,
        partition_types: partition_types(metadata),
        stats_fields,
    };

    // Delete files first: a task references them by index into this list.
    let mut delete_index: HashMap<&ContentKey, usize> = HashMap::new();
    let mut delete_files = Vec::with_capacity(deletes.len());
    for key in &deletes {
        let (file, spec_id) = files.get(key).ok_or_else(|| {
            AppError::Internal(format!(
                "the scan referenced delete file '{}', which is not in the snapshot's \
                 manifests",
                key.path
            ))
        })?;
        delete_index.insert(key, delete_files.len());
        delete_files.push(encoder.content_file(file, *spec_id)?);
    }

    let mut file_scan_tasks = Vec::with_capacity(tasks.len());
    for task in &tasks {
        let data_file = match files.get(&ContentKey::of_path(task.data_file_path())) {
            Some((file, spec_id)) => encoder.content_file(file, *spec_id)?,
            None => {
                let (file, spec_id) = data_file_of(task)?;
                encoder.content_file(&file, spec_id)?
            }
        };

        file_scan_tasks.push(PlannedTask {
            data_file,
            delete_file_references: task
                .deletes()
                .iter()
                .map(|delete| delete_index[&ContentKey::of_delete(delete)])
                .collect(),
            // Not narrowed per file. That is always correct — the client applies
            // it — and never claims a pruning that did not happen.
            residual_filter: residual.clone(),
        });
    }

    Ok(CompletedPlan {
        status: "completed",
        plan_id: new_plan_id(),
        delete_files,
        file_scan_tasks,
    })
}

/// Refuses a snapshot whose equality deletes the scan would not attach.
///
/// A delete written under a spec that partitions by nothing applies to every
/// file. `iceberg` recognises such a spec by its having no fields, and a table
/// whose partition fields were all dropped in format v1 has a spec of `void`
/// ones instead — so its deletes would reach no older file and deleted rows
/// would come back.
///
/// # Errors
///
/// [`AppError::NotSupported`] saying what to run.
async fn refuse_unscoped_equality_deletes(
    table: &Table,
    snapshot: &iceberg::spec::SnapshotRef,
) -> Result<()> {
    let voided: HashSet<i32> = table
        .metadata()
        .partition_specs_iter()
        .filter(|spec| spec.is_unpartitioned() && !spec.fields().is_empty())
        .map(|spec| spec.spec_id())
        .collect();
    if voided.is_empty() {
        return Ok(());
    }

    let list = table
        .manifest_list_reader(snapshot)
        .load()
        .await
        .map_err(AppError::from)?;
    for manifest in list.entries().iter().filter(|manifest| {
        manifest.content == ManifestContentType::Deletes
            && voided.contains(&manifest.partition_spec_id)
    }) {
        let manifest = table
            .manifest_reader()
            .read(manifest)
            .await
            .map_err(AppError::from)?;
        if manifest.entries().iter().any(|entry| {
            entry.status() != ManifestStatus::Deleted
                && entry.data_file().content_type() == DataContentType::EqualityDeletes
        }) {
            return Err(AppError::NotSupported(
                "This table has equality deletes written after its partition fields were \
                 dropped, and a plan made here would miss the older files they apply to. \
                 Rewrite the table's data files so the deletes are applied, and plan again."
                    .to_string(),
            ));
        }
    }
    Ok(())
}

/// Names a plan that is already finished.
fn new_plan_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// What identifies one content file.
///
/// Writers pack many deletion vectors into one Puffin file, so its path names
/// several; the blob's offset and length tell them apart. Any other file is its
/// path alone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ContentKey {
    path: String,
    offset: Option<i64>,
    size: Option<i64>,
}

impl ContentKey {
    fn of_path(path: &str) -> Self {
        Self {
            path: path.to_string(),
            offset: None,
            size: None,
        }
    }

    fn of_file(file: &DataFile) -> Self {
        Self {
            path: file.file_path().to_string(),
            offset: file.content_offset(),
            size: file.content_size_in_bytes(),
        }
    }

    fn of_delete(delete: &FileScanTaskDeleteFile) -> Self {
        Self {
            path: delete.file_path.clone(),
            offset: delete.content_offset,
            size: delete.content_size_in_bytes,
        }
    }
}

/// Reads the snapshot's manifests, keeping the entries `wanted` names. Data
/// manifests are skipped unless `data` says some of those are data files.
async fn read_manifest_files(
    table: &Table,
    snapshot: &iceberg::spec::SnapshotRef,
    wanted: &HashSet<ContentKey>,
    data: bool,
) -> Result<HashMap<ContentKey, (DataFile, i32)>> {
    let mut found = HashMap::new();
    if wanted.is_empty() {
        return Ok(found);
    }

    let manifest_list = table
        .manifest_list_reader(snapshot)
        .load()
        .await
        .map_err(AppError::from)?;

    for manifest_file in manifest_list.entries() {
        if !data && manifest_file.content == ManifestContentType::Data {
            continue;
        }
        let manifest = table
            .manifest_reader()
            .read(manifest_file)
            .await
            .map_err(AppError::from)?;

        for entry in manifest.entries() {
            if entry.status() == ManifestStatus::Deleted {
                continue;
            }
            let key = ContentKey::of_file(entry.data_file());
            if wanted.contains(&key) {
                // The spec id belongs to the manifest, not to the entry: a
                // `DataFile` does not carry it in public API.
                found.insert(
                    key,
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
/// covers **every field that carried it in any schema of the table**: after
/// `ssn` is renamed and a new `ssn` added, both are withheld. A name no schema
/// ever had is a broad permit's mask about other tables, and covers nothing.
pub(crate) fn masked_field_ids(
    columns: &ColumnHistory<'_>,
    obligations: &Obligations,
) -> HashSet<i32> {
    obligations
        .column_masks
        .iter()
        .map(|mask| mask_field_ids(columns, mask))
        .reduce(|all, ids| all.intersection(&ids).copied().collect())
        .unwrap_or_default()
}

/// The field-ids one permit's mask withholds on this table, nested fields
/// included. Intersected across permits only after this expansion, so a permit
/// masking the struct `user` and another masking `user.ssn` both withhold
/// `user.ssn`.
fn mask_field_ids(columns: &ColumnHistory<'_>, mask: &crate::auth::Mask) -> HashSet<i32> {
    let named = mask.columns.iter().flat_map(|name| columns.carriers(name));
    let mut ids: HashSet<i32> = mask
        .field_ids
        .iter()
        .copied()
        .filter(|id| columns.field(*id).is_some())
        .chain(named)
        .collect();

    // A mask on a struct covers everything under it, walked structurally rather
    // than inferred from the dotted path. Iceberg *renders* a nested field as
    // `user.address.zip`, but nothing forbids a top-level column literally named
    // `user.address` — and a prefix test cannot tell the two apart. The nesting
    // is in the schema; there is no need to guess at it.
    let nested: Vec<i32> = columns
        .schemas()
        .flat_map(|schema| {
            let parents = parent_ids(schema);
            let within: Vec<i32> = parents
                .keys()
                .copied()
                .filter(|id| has_ancestor_in(&parents, *id, &ids))
                .collect();
            within
        })
        .collect();
    ids.extend(nested);
    ids
}

/// Whether any field enclosing `id` is in `ids`.
///
/// Walks up the schema's nesting until it reaches a top-level field, which has
/// no parent and therefore terminates the loop.
pub(super) fn has_ancestor_in(parents: &HashMap<i32, i32>, id: i32, ids: &HashSet<i32>) -> bool {
    std::iter::successors(parents.get(&id), |parent| parents.get(parent))
        .any(|parent| ids.contains(parent))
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
/// **field id** resolved by [`masked_field_ids`], so a mask covers the fields
/// beneath a struct and follows a renamed column.
///
/// The field the *client* named resolves with the request's own
/// `case-sensitive` flag, like every other column reference in a plan — see
/// [`CaseSensitivity`].
///
/// # Errors
///
/// [`AppError::InvalidArgument`] naming a field the schema does not have, or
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
        let id = case.resolve(schema, name).map_err(AppError::from)?;
        if masked.contains(&id) {
            let resolved = schema.name_by_field_id(id).unwrap_or(name);
            return Err(AppError::Forbidden(format!(
                "Policy withholds the column '{resolved}', and its statistics would name \
                 its minimum and maximum values."
            )));
        }

        ids.insert(id);
    }
    Ok(Some(ids))
}

/// Refuses a client's filter over a masked column.
///
/// Pruning compares the filter with the column's bounds, so which files come
/// back answers "is there a value like this?" — and enough such questions read
/// the column. The policy's own filter is exempt: the caller does not choose it.
///
/// # Errors
///
/// [`AppError::Forbidden`] naming the column.
fn refuse_masked_filter(
    filter: &Filter,
    columns: &ColumnHistory<'_>,
    masked: &HashSet<i32>,
) -> Result<()> {
    match filter.field_ids().iter().find(|id| masked.contains(id)) {
        None => Ok(()),
        Some(id) => Err(AppError::Forbidden(format!(
            "Policy withholds the column '{}', and filtering on it would reveal which \
             values it holds. Remove it from the filter.",
            columns.name(*id)
        ))),
    }
}

/// Checks that `select` names columns this table has.
///
/// # Errors
///
/// [`AppError::InvalidArgument`] naming the first it does not.
fn validate_select(names: Option<&[String]>, schema: &Schema, case: CaseSensitivity) -> Result<()> {
    for name in names.unwrap_or_default() {
        if !iceberg::metadata_columns::is_metadata_column_name(name) {
            case.resolve(schema, name).map_err(AppError::from)?;
        }
    }
    Ok(())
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
    metadata: &TableMetadata,
    columns: &ColumnHistory<'_>,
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
            let column = columns.name(field.source_id);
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

/// The filter the client must still apply to the rows it reads — sent only
/// when policy restricts the rows.
///
/// The client's own filter conjoined with the published form of the policy's:
/// pruning is conservative, so a file that survives may hold rows the policy
/// excludes. Without a policy half the residual would be the client's own
/// filter, echoed on every task; the expressions spec asks a service to omit it
/// ("Compatibility with REST catalog expressions"), and the reader derives it
/// from the filter it sent.
fn residual_filter(requested: Option<&Value>, policy: Option<&RowFilter>) -> Option<Value> {
    let policy = policy?.to_json();
    Some(match requested {
        Some(requested) => json!({ "type": "and", "left": requested, "right": policy }),
        None => policy,
    })
}

// ============================================================================
// Encoding a content file
// ============================================================================

/// Encodes content files in the spec's `ContentFile` shape.
struct Encoder<'a> {
    /// The schema bounds are typed by.
    schema: &'a Schema,
    /// Each partition spec's tuple type; see [`partition_types`].
    partition_types: HashMap<i32, Vec<Option<Type>>>,
    /// The fields the client asked statistics for.
    stats_fields: Option<HashSet<i32>>,
}

impl Encoder<'_> {
    fn content_file(&self, file: &DataFile, spec_id: i32) -> Result<Value> {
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
                self.partition_types
                    .get(&spec_id)
                    .map_or(&[], Vec::as_slice),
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
        if let Some(wanted) = &self.stats_fields {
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
                self.schema,
            )?;
            insert_value_map(
                &mut out,
                "upper-bounds",
                file.upper_bounds(),
                wanted,
                self.schema,
            )?;
        }

        Ok(Value::Object(out))
    }
}

/// The data file a scan task reads, and its partition spec, for the common case
/// where the data manifests were not re-read.
///
/// A task does not carry the file's split offsets, sort order or statistics,
/// all of which the spec makes optional.
fn data_file_of(task: &FileScanTask) -> Result<(DataFile, i32)> {
    let spec_id = task.partition_spec().map_or(0, |spec| spec.spec_id());
    let record_count = task.record_count().ok_or_else(|| {
        AppError::Internal(format!(
            "the scan split '{}', which a plan describes whole",
            task.data_file_path()
        ))
    })?;
    let file = DataFileBuilder::default()
        .content(DataContentType::Data)
        .file_path(task.data_file_path().to_string())
        .file_format(task.data_file_format())
        .partition(task.partition().cloned().unwrap_or_else(Struct::empty))
        .partition_spec_id(spec_id)
        .record_count(record_count)
        .file_size_in_bytes(task.file_size_in_bytes())
        .key_metadata(task.key_metadata().map(<[u8]>::to_vec))
        .first_row_id(task.first_row_id())
        .build()
        .map_err(|e| AppError::Internal(format!("could not describe a planned file: {e}")))?;
    Ok((file, spec_id))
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
/// A source column is looked up in every schema the table has had: files outlive
/// a dropped column, and carry its values.
fn partition_types(metadata: &TableMetadata) -> HashMap<i32, Vec<Option<Type>>> {
    let columns = ColumnHistory::from(metadata);
    metadata
        .partition_specs_iter()
        .map(|spec| {
            let types = spec
                .fields()
                .iter()
                .map(|field| {
                    let source = columns.field(field.source_id)?;
                    field.transform.result_type(&source.field_type).ok()
                })
                .collect();
            (spec.spec_id(), types)
        })
        .collect()
}

/// Encodes partition values as the spec's ordered list of primitive values.
///
/// `types` is the partition tuple's declared type — see [`partition_types`] for
/// why the literal is not enough on its own.
///
/// # Errors
///
/// [`AppError::Internal`] for a value whose type the metadata does not say.
fn partition_json(partition: &Struct, types: &[Option<Type>]) -> Result<Vec<Value>> {
    partition
        .iter()
        .enumerate()
        .map(|(index, literal)| match (literal, types.get(index)) {
            (None, _) => Ok(Value::Null),
            (Some(literal), Some(Some(declared))) => {
                single_value_json(literal.clone(), declared).map_err(AppError::from)
            }
            _ => Err(AppError::Internal(
                "a file carries a partition value for a column no schema of this table has"
                    .to_string(),
            )),
        })
        .collect()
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
        encoded.push(single_value_json(datum.clone().into(), &field_type).map_err(AppError::from)?);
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
    fn the_default_path_carries_the_row_id_and_the_key() {
        fn task(first_row_id: Option<i64>) -> FileScanTask {
            let schema = Schema::builder()
                .with_fields(vec![
                    NestedField::required(1, "id", Type::Primitive(PrimitiveType::Long)).into(),
                ])
                .build()
                .unwrap();
            FileScanTask::builder()
                .with_file_size_in_bytes(10)
                .with_start(0)
                .with_length(10)
                .with_record_count(Some(5))
                .with_first_row_id(first_row_id)
                .with_key_metadata(Some([0xab, 0x01].into()))
                .with_data_file_path("memory://wh/db/t/data/a.parquet".to_string())
                .with_data_file_format(iceberg::spec::DataFileFormat::Parquet)
                .with_schema(schema.into())
                .with_project_field_ids(vec![1])
                .with_case_sensitive(true)
                .build()
                .unwrap()
        }

        let with = encode(&data_file_of(&task(Some(1000))).unwrap().0);
        assert_eq!(with["first-row-id"], json!(1000), "{with}");
        assert_eq!(
            with["key-metadata"],
            json!("ab01"),
            "an encrypted file cannot be read without it: {with}"
        );

        let without = encode(&data_file_of(&task(None)).unwrap().0);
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

        let encoded = partition_json(&tuple(), &types[&spec_id]).expect("encodes");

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

    /// Files outlive a dropped column and still carry its values, which are typed
    /// by the schema that had it.
    #[test]
    fn a_dropped_source_column_still_types_its_partition_values() {
        let before = metadata();
        let dropped = Schema::builder()
            .with_schema_id(1)
            .with_fields(vec![
                NestedField::optional(9, "k", Type::Primitive(PrimitiveType::String)).into(),
            ])
            .build()
            .expect("schema");
        let mut document = serde_json::to_value(&before).expect("document");
        document["schemas"]
            .as_array_mut()
            .expect("schemas")
            .push(serde_json::to_value(&dropped).expect("schema"));
        document["current-schema-id"] = json!(1);
        document["partition-specs"]
            .as_array_mut()
            .expect("specs")
            .push(json!({ "spec-id": 7, "fields": [] }));
        document["default-spec-id"] = json!(7);
        let after: TableMetadata = serde_json::from_value(document).expect("metadata");

        let types = partition_types(&after);
        let encoded =
            partition_json(&tuple(), &types[&before.default_partition_spec_id()]).expect("encodes");
        assert_eq!(encoded[0], json!("2024-01-01"));
        assert_eq!(encoded[2], json!("14.20"));
    }

    /// A null partition value stays null whichever path encodes it.
    #[test]
    fn a_null_partition_value_is_null() {
        let metadata = metadata();
        let types = partition_types(&metadata);
        let tuple = Struct::from_iter([None, None, None]);

        let encoded =
            partition_json(&tuple, &types[&metadata.default_partition_spec_id()]).expect("encodes");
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
                        NestedField::optional(3, "id", Type::Primitive(PrimitiveType::Long)).into(),
                    ])),
                )
                .into(),
                // A top-level column whose *name* contains a dot.
                NestedField::optional(2, "user.ssn", Type::Primitive(PrimitiveType::String)).into(),
            ])
            .build()
            .expect("schema builds");

        let parents = parent_ids(&schema);
        assert_eq!(
            parents.get(&3),
            Some(&1),
            "the nested field really is inside the struct"
        );
        assert_eq!(
            parents.get(&2),
            None,
            "the dotted top-level column is nobody's child"
        );

        let projections = super::super::restrictions::for_table(
            &metadata_with(schema),
            &Obligations {
                row_filters: Vec::new(),
                column_masks: vec![crate::auth::Mask::columns([
                    "user".to_string(),
                    "user.ssn".to_string(),
                ])],
            },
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
            HashSet::from([1, 2]),
            "both masked columns are published; neither swallows the other"
        );
    }

    /// A broad permit's filter naming a column *this* table does not have is the
    /// ordinary shape, not an error: `resource in Tenant::"acme"` with a filter
    /// on `region` reaches every table in the tenant and most have no `region`.
    ///
    /// It selects **no files** rather than refusing the plan: `loadTable` tells the
    /// client it must plan here, so a refusal would leave it no way to comply.
    #[test]
    fn a_policy_filter_this_table_cannot_carry_selects_nothing() {
        let schema = nested_schema();
        let obligations = Obligations {
            row_filters: vec![json!({
                "type": "eq",
                "term": "region",
                "value": "EU",
            })],
            column_masks: Vec::new(),
        };

        let predicate =
            bind(&schema, &obligations).map(|policy| policy.predicate(&(&schema).into()));
        assert_eq!(
            predicate,
            Some(Predicate::AlwaysFalse),
            "an unbindable branch denies every row instead of refusing the plan"
        );
    }

    /// One unbindable branch must not take the others with it: permits grant, so
    /// the filters are OR-ed and `false` is the identity of that union.
    #[test]
    fn an_unbindable_branch_does_not_void_the_branches_beside_it() {
        let schema = nested_schema();
        let obligations = Obligations {
            row_filters: vec![
                json!({ "type": "eq", "term": "region", "value": "EU" }),
                json!({ "type": "eq", "term": "amount", "value": 7 }),
            ],
            column_masks: Vec::new(),
        };

        let predicate = bind(&schema, &obligations)
            .expect("a filter")
            .predicate(&(&schema).into());
        assert_ne!(
            predicate,
            Predicate::AlwaysFalse,
            "the bindable branch still grants what it grants"
        );
        assert_ne!(
            predicate,
            Predicate::AlwaysTrue,
            "and the unbindable one is never widened away"
        );
    }

    fn bind(schema: &Schema, obligations: &Obligations) -> Option<RowFilter> {
        RowFilter::bind(&schema.into(), obligations)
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
            residual_filter(
                Some(&requested),
                bind(&schema, &Obligations::default()).as_ref()
            ),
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

        let policy = bind(&schema, &obligations).expect("a filter");
        let residual = residual_filter(Some(&requested), Some(&policy)).expect("kept");
        assert_eq!(residual["type"], "and");
        assert_eq!(residual["left"], requested);
        assert_eq!(residual["right"], policy.to_json());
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
        let masked = masked_field_ids(&(&metadata).into(), &obligations);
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
        let masked = masked_field_ids(&(&metadata).into(), &obligations);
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

    /// A `@column_mask` names a column and a `commitTable` may rename one. The
    /// mask stays on the field.
    #[test]
    fn a_mask_follows_a_renamed_nested_column() {
        // The schema the policy was written against.
        let original = nested_schema();

        // The builder numbers nested fields last, so `ssn` is field 3.
        // `user.ssn` has been renamed to `user.tax_id`; the policy still says `ssn`.
        let renamed = Schema::builder()
            .with_fields(vec![
                NestedField::required(
                    1,
                    "user",
                    Type::Struct(iceberg::spec::StructType::new(vec![
                        NestedField::optional(3, "tax_id", Type::Primitive(PrimitiveType::String))
                            .into(),
                    ])),
                )
                .into(),
                NestedField::optional(2, "amount", Type::Primitive(PrimitiveType::Long)).into(),
            ])
            .build()
            .expect("schema builds");

        let obligations = Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns(["user.ssn".to_string()])],
        };

        let metadata = metadata_after_change(original, renamed);
        let renamed = metadata.current_schema().field_id_by_name("user.tax_id");
        assert_eq!(
            masked_field_ids(&(&metadata).into(), &obligations),
            renamed.into_iter().collect(),
        );
    }

    /// A broad permit carrying `@column_mask("ssn")` reaches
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

        let masked = masked_field_ids(&(&metadata_with(schema)).into(), &obligations);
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
        let masked = masked_field_ids(&(&metadata).into(), &obligations);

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
        let masked = masked_field_ids(&(&metadata).into(), &obligations);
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
            ..Default::default()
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
        Encoder {
            schema: &schema,
            partition_types: HashMap::new(),
            stats_fields: None,
        }
        .content_file(file, 0)
        .expect("encodes")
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
            file_scan_tasks: vec![PlannedTask {
                data_file: Value::Object(data),
                delete_file_references: vec![0],
                residual_filter: None,
            }],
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
            task.data_file["file-path"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );
        for index in &task.delete_file_references {
            let delete = &plan.delete_files[*index];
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

    // ------------------------------------------------------------------------
    // Whole plans, over manifests written by the test
    // ------------------------------------------------------------------------

    fn field(id: i32, name: &str) -> Value {
        json!({ "id": id, "name": name, "required": false, "type": "string" })
    }

    /// A v3 table whose schemas are `schemas`, oldest first and the last one
    /// current, with one snapshot written under the *first*.
    async fn planned_table(
        schemas: &[Vec<Value>],
        data: Vec<DataFile>,
        deletes: Vec<DataFile>,
    ) -> (tempfile::TempDir, Table) {
        planned_table_with(schemas, json!([]), 0, data, deletes).await
    }

    /// The same, partitioned by `spec`, with the snapshot naming `snapshot_schema`
    /// while its manifests were still written under the first schema.
    async fn planned_table_with(
        schemas: &[Vec<Value>],
        spec: Value,
        snapshot_schema: i32,
        data: Vec<DataFile>,
        deletes: Vec<DataFile>,
    ) -> (tempfile::TempDir, Table) {
        use iceberg::spec::{ManifestListWriter, ManifestWriterBuilder};

        let schemas: Vec<Value> = schemas
            .iter()
            .enumerate()
            .map(|(id, fields)| json!({ "type": "struct", "schema-id": id, "fields": fields }))
            .collect();
        let mut document = json!({
            "format-version": 3,
            "table-uuid": uuid::Uuid::new_v4(),
            "location": "memory://wh/db/t",
            "last-sequence-number": 1,
            "last-updated-ms": 1_700_000_000_000_i64,
            "last-column-id": 100,
            "current-schema-id": schemas.len() - 1,
            "schemas": schemas,
            "partition-specs": [{ "spec-id": 0, "fields": spec }],
            "default-spec-id": 0,
            "last-partition-id": 1010,
            "sort-orders": [{ "order-id": 0, "fields": [] }],
            "default-sort-order-id": 0,
            "next-row-id": 100,
        });
        let empty: TableMetadata = serde_json::from_value(document.clone()).expect("metadata");
        let schema = empty.schema_by_id(0).expect("schema 0").clone();
        let spec = empty.default_partition_spec().as_ref().clone();

        let dir = tempfile::tempdir().expect("tempdir");
        let io = crate::catalog::file_io::build_file_io().expect("file io");
        let base = crate::location::url_from_path(dir.path());

        let mut manifests = Vec::new();
        for (name, files) in [("data", data), ("deletes", deletes)] {
            if files.is_empty() {
                continue;
            }
            let output = io.new_output(format!("{base}/{name}.avro")).unwrap();
            let builder = ManifestWriterBuilder::new(output, Some(1), schema.clone(), spec.clone());
            let mut writer = if name == "data" {
                builder.build_v3_data()
            } else {
                builder.build_v3_deletes()
            };
            for file in files {
                writer.add_file(file, 1).expect("file is added");
            }
            manifests.push(writer.write_manifest_file().await.expect("manifest"));
        }
        let list_path = format!("{base}/snap-1.avro");
        let output = io.new_output(&list_path).unwrap().writer().await.unwrap();
        let mut list = ManifestListWriter::v3(output, 1, None, 1, Some(0));
        list.add_manifests(manifests.into_iter()).expect("list");
        list.close().await.expect("list closes");

        document["current-snapshot-id"] = json!(1);
        document["refs"] = json!({ "main": { "snapshot-id": 1, "type": "branch" } });
        document["snapshots"] = json!([{
            "snapshot-id": 1,
            "sequence-number": 1,
            "timestamp-ms": 1_700_000_000_000_i64,
            "manifest-list": list_path,
            "schema-id": snapshot_schema,
            "first-row-id": 0,
            "added-rows": 100,
            "summary": { "operation": "append" },
        }]);

        let table = Table::builder()
            .runtime(iceberg::Runtime::try_current().unwrap())
            .identifier(iceberg::TableIdent::from_strs(["db", "t"]).unwrap())
            .metadata(serde_json::from_value::<TableMetadata>(document).expect("metadata"))
            .file_io(io)
            .build()
            .expect("table");
        (dir, table)
    }

    /// A one-row data file whose string column `id` holds only `value`.
    fn data_file(path: &str, id: i32, value: &str) -> DataFile {
        iceberg::spec::DataFileBuilder::default()
            .content(DataContentType::Data)
            .file_path(path.to_string())
            .file_format(iceberg::spec::DataFileFormat::Parquet)
            .record_count(1)
            .file_size_in_bytes(10)
            .partition_spec_id(0)
            .value_counts(HashMap::from([(id, 1)]))
            .null_value_counts(HashMap::from([(id, 0)]))
            .lower_bounds(HashMap::from([(id, Datum::string(value))]))
            .upper_bounds(HashMap::from([(id, Datum::string(value))]))
            .build()
            .expect("data file")
    }

    fn deletion_vector(puffin: &str, data: &str, offset: i64, size: i64) -> DataFile {
        iceberg::spec::DataFileBuilder::default()
            .content(DataContentType::PositionDeletes)
            .file_path(puffin.to_string())
            .file_format(iceberg::spec::DataFileFormat::Puffin)
            .record_count(1)
            .file_size_in_bytes(500)
            .partition_spec_id(0)
            .referenced_data_file(Some(data.to_string()))
            .content_offset(Some(offset))
            .content_size_in_bytes(Some(size))
            .build()
            .expect("deletion vector")
    }

    fn masking(columns: &[&str]) -> Obligations {
        Obligations {
            row_filters: Vec::new(),
            column_masks: vec![crate::auth::Mask::columns(columns.iter().copied())],
        }
    }

    fn filtering(filter: Value) -> Obligations {
        Obligations {
            row_filters: vec![filter],
            column_masks: Vec::new(),
        }
    }

    fn filter_request(filter: Value) -> PlanTableScanRequest {
        PlanTableScanRequest {
            filter: Some(filter),
            case_sensitive: true,
            ..Default::default()
        }
    }

    fn eq(column: &str, value: &str) -> Value {
        json!({ "type": "eq", "term": column, "value": value })
    }

    async fn tasks(table: &Table, request: Value, obligations: Obligations) -> usize {
        build_plan(table, &filter_request(request), &obligations)
            .await
            .unwrap_or_else(|e| panic!("{e:?}"))
            .file_scan_tasks
            .len()
    }

    /// Writers pack many deletion vectors into one Puffin file, so the path
    /// alone does not name one. Collapsed by path, every task but one loses its
    /// deletes and the deleted rows come back.
    #[tokio::test]
    async fn deletion_vectors_sharing_a_puffin_file_stay_distinct() {
        let (a, b) = ("memory://wh/db/t/a.parquet", "memory://wh/db/t/b.parquet");
        let puffin = "memory://wh/db/t/dv.puffin";
        let (_dir, table) = planned_table(
            &[vec![field(1, "c")]],
            vec![data_file(a, 1, "x"), data_file(b, 1, "x")],
            vec![
                deletion_vector(puffin, a, 4, 40),
                deletion_vector(puffin, b, 44, 50),
            ],
        )
        .await;

        for stats_fields in [None, Some(vec!["c".to_string()])] {
            let request = PlanTableScanRequest {
                stats_fields,
                case_sensitive: true,
                ..Default::default()
            };
            let plan = build_plan(&table, &request, &Obligations::default())
                .await
                .expect("plans");
            assert_eq!(plan.delete_files.len(), 2, "{:?}", plan.delete_files);
            assert_eq!(plan.file_scan_tasks.len(), 2);
            for task in &plan.file_scan_tasks {
                let references = &task.delete_file_references;
                assert_eq!(references.len(), 1, "{task:?}");
                let delete = &plan.delete_files[references[0]];
                assert_eq!(
                    delete["referenced-data-file"], task.data_file["file-path"],
                    "each task keeps its own vector"
                );
            }
        }
    }

    /// Pruning by a masked column's bounds answers "is there a value like this?"
    /// one request at a time, which reads the column the mask withholds.
    #[tokio::test]
    async fn a_client_filter_on_a_masked_column_is_refused() {
        let user = json!({ "id": 2, "name": "user", "required": false, "type": {
            "type": "struct", "fields": [field(3, "ssn")]
        }});
        let (_dir, table) = planned_table(
            &[vec![field(1, "region"), user]],
            vec![data_file("memory://wh/db/t/a.parquet", 1, "EU")],
            Vec::new(),
        )
        .await;

        let by_id = json!({ "type": "eq", "left": { "type": "reference", "id": 3 }, "right": "1" });
        for (mask, filter) in [
            ("region", eq("region", "EU")),
            ("user.ssn", eq("user.ssn", "1")),
            ("user", eq("user.ssn", "1")),
            ("user", by_id),
            (
                "region",
                json!({ "type": "not", "child": {
                    "type": "or", "left": true, "right": { "type": "is-null", "term": "region" }
                }}),
            ),
        ] {
            let refused =
                build_plan(&table, &filter_request(filter.clone()), &masking(&[mask])).await;
            assert!(
                matches!(refused, Err(AppError::Forbidden(_))),
                "a filter over the masked {mask} was planned: {filter}"
            );
        }

        assert_eq!(
            tasks(&table, eq("region", "EU"), masking(&["user"])).await,
            1,
            "an unmasked column still filters"
        );
        let own = Obligations {
            row_filters: vec![eq("region", "EU")],
            ..masking(&["region"])
        };
        assert_eq!(
            tasks(&table, json!(true), own).await,
            1,
            "the policy's own filter may read the column it masks"
        );
    }

    /// A filter names columns of the schema the client sees, while pruning reads
    /// files of the snapshot's. Matching the two by name is a `400` for a new
    /// name and the wrong column for a reused one.
    #[tokio::test]
    async fn a_filter_follows_field_ids_into_the_snapshots_schema() {
        let (_dir, table) = planned_table(
            &[
                vec![field(1, "k"), field(2, "a")],
                vec![field(1, "k"), field(2, "b"), field(3, "a")],
            ],
            vec![data_file("memory://wh/db/t/a.parquet", 2, "x")],
            Vec::new(),
        )
        .await;
        let open = Obligations::default;

        assert_eq!(tasks(&table, eq("b", "x"), open()).await, 1);
        assert_eq!(
            tasks(&table, eq("b", "y"), open()).await,
            0,
            "the renamed column still prunes by its own bounds"
        );
        assert_eq!(
            tasks(&table, eq("a", "y"), open()).await,
            1,
            "the new `a` is in no file, so it cannot prune by the old one's bounds"
        );
        assert_eq!(
            tasks(
                &table,
                json!({ "type": "not", "child": eq("a", "y") }),
                open()
            )
            .await,
            1,
            "and widens under a negation too"
        );

        let by_id = |id: i32, value: &str| {
            json!({
                "type": "eq",
                "left": { "type": "reference", "id": id },
                "right": { "type": "literal", "value": value }
            })
        };
        assert_eq!(
            tasks(&table, json!(true), filtering(by_id(2, "x"))).await,
            1
        );
        assert_eq!(
            tasks(&table, json!(true), filtering(by_id(3, "x"))).await,
            0,
            "a restriction over a column no file has grants no file"
        );
        assert_eq!(
            tasks(
                &table,
                json!(true),
                filtering(json!({ "type": "not", "child": by_id(3, "x") }))
            )
            .await,
            0,
            "whichever way it is written"
        );
    }

    /// `select` never narrows the response, so a projection the scan could not
    /// run is no reason to refuse; a column that does not exist still is.
    #[tokio::test]
    async fn select_is_validated_against_the_schema_the_client_sees() {
        let (_dir, table) = planned_table(
            &[vec![field(1, "k")], vec![field(1, "k"), field(2, "added")]],
            vec![data_file("memory://wh/db/t/a.parquet", 1, "x")],
            Vec::new(),
        )
        .await;
        let select = |name: &str| PlanTableScanRequest {
            select: Some(vec![name.to_string()]),
            case_sensitive: true,
            ..Default::default()
        };

        let plan = build_plan(&table, &select("added"), &Obligations::default())
            .await
            .expect("a column added after the snapshot is selectable");
        assert_eq!(plan.file_scan_tasks.len(), 1);

        let refused = build_plan(&table, &select("nope"), &Obligations::default()).await;
        assert!(matches!(refused, Err(AppError::InvalidArgument(_))));
    }

    /// Renaming `ssn` away and adding a new `ssn` moves the name, not the data.
    /// The mask follows every field that ever carried it.
    #[tokio::test]
    async fn a_mask_covers_every_field_that_ever_carried_the_name() {
        let (_dir, table) = planned_table(
            &[
                vec![field(1, "k"), field(2, "ssn")],
                vec![field(1, "k"), field(2, "x")],
                vec![field(1, "k"), field(2, "x"), field(3, "ssn")],
            ],
            vec![data_file("memory://wh/db/t/a.parquet", 2, "123")],
            Vec::new(),
        )
        .await;

        let masked = masked_field_ids(&table.metadata().into(), &masking(&["ssn"]));
        assert_eq!(masked, HashSet::from([2, 3]));

        let refused = build_plan(&table, &filter_request(eq("x", "123")), &masking(&["ssn"])).await;
        assert!(matches!(refused, Err(AppError::Forbidden(_))));
    }

    /// A row filter whose name was carried by two live fields does not say which
    /// one it restricts, so it grants nothing; one that was merely renamed keeps
    /// restricting the same field.
    #[tokio::test]
    async fn a_row_filter_follows_a_rename_and_refuses_an_ambiguous_name() {
        let file = || vec![data_file("memory://wh/db/t/a.parquet", 2, "EU")];
        let first = vec![field(1, "k"), field(2, "region")];

        let (_dir, renamed) = planned_table(
            &[first.clone(), vec![field(1, "k"), field(2, "area")]],
            file(),
            Vec::new(),
        )
        .await;
        assert_eq!(
            published(&renamed, eq("region", "EU"))["left"]["id"],
            json!(2)
        );
        assert_eq!(
            tasks(&renamed, json!(true), filtering(eq("region", "EU"))).await,
            1
        );
        assert_eq!(
            tasks(&renamed, json!(true), filtering(eq("region", "US"))).await,
            0
        );

        let (_dir, reused) = planned_table(
            &[
                first,
                vec![field(1, "k"), field(2, "area"), field(3, "region")],
            ],
            file(),
            Vec::new(),
        )
        .await;
        assert_eq!(published(&reused, eq("region", "EU")), json!(false));
        assert_eq!(
            tasks(&reused, json!(true), filtering(eq("region", "EU"))).await,
            0
        );
    }

    fn typed(id: i32, name: &str, ty: Value, required: bool) -> Value {
        json!({ "id": id, "name": name, "required": required, "type": ty })
    }

    /// A one-row file holding only `value`, in the partition `value` when there
    /// is one.
    fn file_of(path: &str, id: i32, value: Datum, partition: Option<Literal>) -> DataFile {
        let partition: Vec<_> = partition.into_iter().map(Some).collect();
        iceberg::spec::DataFileBuilder::default()
            .content(DataContentType::Data)
            .file_path(path.to_string())
            .file_format(iceberg::spec::DataFileFormat::Parquet)
            .record_count(1)
            .file_size_in_bytes(10)
            .partition_spec_id(0)
            .partition(Struct::from_iter(partition))
            .value_counts(HashMap::from([(id, 1)]))
            .null_value_counts(HashMap::from([(id, 0)]))
            .lower_bounds(HashMap::from([(id, value.clone())]))
            .upper_bounds(HashMap::from([(id, value)]))
            .build()
            .expect("data file")
    }

    /// A file from before `int` became `long` holds its bounds as `int`, and a
    /// `long` literal is neither below, above nor equal to one: `n > 5` lost the
    /// file and its rows with it.
    #[tokio::test]
    async fn a_promoted_column_loses_no_rows() {
        let table = async |spec: Value, partition: Option<Literal>| {
            planned_table_with(
                &[
                    vec![typed(1, "n", json!("int"), false)],
                    vec![typed(1, "n", json!("long"), false)],
                ],
                spec,
                1,
                vec![file_of(
                    "memory://wh/db/t/a.parquet",
                    1,
                    Datum::int(7),
                    partition,
                )],
                Vec::new(),
            )
            .await
        };
        let (_a, plain) = table(json!([]), None).await;
        let (_b, partitioned) = table(
            json!([{ "source-id": 1, "field-id": 1000, "name": "n", "transform": "identity" }]),
            Some(Literal::int(7)),
        )
        .await;

        for filter in [
            json!({ "type": "gt", "term": "n", "value": 5 }),
            json!({ "type": "eq", "term": "n", "value": 7 }),
            json!({ "type": "in", "term": "n", "values": [6, 7] }),
            json!({ "type": "not", "child": { "type": "lt", "term": "n", "value": 5 } }),
        ] {
            for table in [&plain, &partitioned] {
                assert_eq!(
                    tasks(table, filter.clone(), Obligations::default()).await,
                    1,
                    "{filter}"
                );
            }
        }
    }

    /// `zip` is required, and null all the same where `address` is.
    #[tokio::test]
    async fn a_required_field_is_null_with_its_optional_struct() {
        let zip = typed(2, "zip", json!("string"), true);
        let address = json!({ "type": "struct", "fields": [zip] });
        let (_dir, table) = planned_table(
            &[vec![field(3, "k"), typed(1, "address", address, false)]],
            vec![data_file("memory://wh/db/t/a.parquet", 3, "x")],
            Vec::new(),
        )
        .await;
        let is_null = json!({ "type": "is-null", "term": "address.zip" });
        let not_null = json!({ "type": "not-null", "term": "address.zip" });
        for filter in [is_null, json!({ "type": "not", "child": not_null })] {
            assert_eq!(
                tasks(&table, filter.clone(), Obligations::default()).await,
                1,
                "{filter}"
            );
        }
    }

    /// Three ways a `truncate` partition answered wrongly: a decimal lost its
    /// scale and failed the plan, a binary value had no truncation at all, and a
    /// prefix was measured in bytes against a width in characters.
    #[tokio::test]
    async fn a_truncated_partition_neither_fails_a_plan_nor_loses_rows() {
        let decimal = PrimitiveType::Decimal {
            precision: 9,
            scale: 2,
        };
        for (ty, value, partition, filter) in [
            (
                json!("decimal(9, 2)"),
                Datum::decimal_from_str("14.20")
                    .and_then(|datum| datum.to(&Type::Primitive(decimal)))
                    .expect("decimal"),
                Literal::decimal(1420),
                json!({ "type": "eq", "term": "c", "value": "14.20" }),
            ),
            (
                json!("binary"),
                Datum::binary([1, 2, 3, 4]),
                Literal::binary(vec![1, 2, 3]),
                json!({ "type": "eq", "term": "c", "value": "01020304" }),
            ),
            (
                json!("string"),
                Datum::string("éab"),
                Literal::string("éab"),
                json!({ "type": "starts-with", "term": "c", "value": "éa" }),
            ),
        ] {
            let (_dir, table) = planned_table_with(
                &[vec![typed(1, "c", ty.clone(), false)]],
                json!([{ "source-id": 1, "field-id": 1000, "name": "c_trunc", "transform": "truncate[3]" }]),
                0,
                vec![file_of("memory://wh/db/t/a.parquet", 1, value, Some(partition))],
                Vec::new(),
            )
            .await;
            assert_eq!(
                tasks(&table, filter, Obligations::default()).await,
                1,
                "{ty}"
            );
        }
    }

    /// Every task repeats the residual, so the length of a filter is multiplied
    /// by the number of files.
    #[tokio::test]
    async fn a_filter_too_long_for_its_files_is_refused() {
        let files = (0..200)
            .map(|n| data_file(&format!("memory://wh/db/t/{n}.parquet"), 1, "EU"))
            .collect();
        let (_dir, table) = planned_table(&[vec![field(1, "region")]], files, Vec::new()).await;
        let list = |length: usize| {
            let mut values = vec!["x".repeat(1000); length];
            values.push("EU".to_string());
            json!({ "type": "in", "term": "region", "values": values })
        };
        let restricted = || filtering(eq("region", "EU"));

        assert_eq!(tasks(&table, list(10), restricted()).await, 200);
        let refused = build_plan(&table, &filter_request(list(400)), &restricted()).await;
        assert!(matches!(refused, Err(AppError::BadRequest(_))));
        assert_eq!(
            tasks(&table, list(400), Obligations::default()).await,
            200,
            "without a policy there is no residual to repeat"
        );
    }

    /// Dropping the partition field of a v1 table leaves a `void` one. Deletes
    /// written then apply to the whole table, and the scan would not say so.
    #[tokio::test]
    async fn equality_deletes_under_a_voided_spec_are_not_lost_silently() {
        let void =
            json!([{ "source-id": 1, "field-id": 1000, "name": "k_void", "transform": "void" }]);
        let delete = |content| {
            iceberg::spec::DataFileBuilder::default()
                .content(content)
                .file_path("memory://wh/db/t/d.parquet".to_string())
                .file_format(iceberg::spec::DataFileFormat::Parquet)
                .record_count(1)
                .file_size_in_bytes(10)
                .partition_spec_id(0)
                .partition(Struct::from_iter([None]))
                .equality_ids(Some(vec![1]))
                .build()
                .expect("delete file")
        };
        for (content, planned) in [
            (DataContentType::EqualityDeletes, false),
            (DataContentType::PositionDeletes, true),
        ] {
            let (_dir, table) = planned_table_with(
                &[vec![field(1, "k")]],
                void.clone(),
                0,
                Vec::new(),
                vec![delete(content)],
            )
            .await;
            let request = filter_request(json!(true));
            let plan = build_plan(&table, &request, &Obligations::default()).await;
            assert_eq!(plan.is_ok(), planned, "{content:?}: {plan:?}");
        }
    }

    fn published(table: &Table, filter: Value) -> Value {
        super::super::restrictions::for_table(table.metadata(), &filtering(filter))
            .expect("restrictions build")
            .expect("restricted")
            .required_row_filter
            .expect("a filter")
    }

    /// What `loadTable` publishes and what the plan prunes by are one reading of
    /// the policy's filter, whatever flag the client sent.
    #[tokio::test]
    async fn the_published_filter_and_the_pruning_one_agree() {
        let count = json!({ "id": 2, "name": "count", "required": false, "type": "long" });
        let (_dir, table) = planned_table(
            &[vec![field(1, "region"), count]],
            vec![data_file("memory://wh/db/t/a.parquet", 1, "EU")],
            Vec::new(),
        )
        .await;

        for (filter, grants) in [
            (eq("region", "EU"), true),
            (eq("REGION", "EU"), true),
            (eq("nope", "EU"), false),
            (json!({ "type": "eq", "term": "region", "value": 7 }), false),
            (eq("count", "seven"), false),
            (
                json!({ "type": "starts-with", "term": "count", "value": 7 }),
                false,
            ),
        ] {
            assert_eq!(
                published(&table, filter.clone()) != json!(false),
                grants,
                "published: {filter}"
            );
            for case_sensitive in [true, false] {
                let request = PlanTableScanRequest {
                    case_sensitive,
                    ..Default::default()
                };
                let plan = build_plan(&table, &request, &filtering(filter.clone()))
                    .await
                    .expect("plans");
                assert_eq!(
                    plan.file_scan_tasks.len() == 1,
                    grants,
                    "planned with case-sensitive={case_sensitive}: {filter}"
                );
            }
        }
    }
}

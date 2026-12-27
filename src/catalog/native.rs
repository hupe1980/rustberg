//! The catalog protocol, once, over whatever registry holds the pointers.
//!
//! A [`Registry`] stores small records and swaps them atomically. Everything
//! that makes those records a catalog lives here: reading and writing metadata
//! files, checking a commit's requirements, retrying a lost race, choosing a
//! table's location, and removing files that nothing points at. Both backends
//! get it from the blanket [`CatalogStore`] implementation below, so they cannot
//! answer the same commit differently.
//!
//! # A commit
//!
//! 1. Read each table's pointer and metadata; check the requirements.
//! 2. Write the new metadata files, each under a fresh UUID.
//! 3. Swap every pointer in one [`Registry::swap`].
//!
//! Object storage is only touched outside the registry's transaction. A commit
//! refused at any step deletes the files it wrote: this is the only moment their
//! paths are known. One whose outcome is *unknown* — the registry failed while
//! committing — deletes nothing, because the pointer may already have moved.

use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::{StreamExt, stream};
use iceberg::io::FileIO;
use iceberg::spec::{
    MetadataLog, TableMetadata, TableMetadataBuilder, TableMetadataRef, ViewMetadata,
};
use iceberg::table::Table;
use iceberg::{
    Error, ErrorKind, Namespace, NamespaceIdent, Result, Runtime, TableCreation, TableIdent,
};
use tokio_util::task::TaskTracker;

use super::capabilities::Capabilities;
use super::store::{CatalogStore, Page, PageRequest, StorageHealthStatus, TableCommit};
use super::{initial, metadata_file, purge};
use crate::governance::{Governance, GovernanceEdit};
use crate::labels::Labels;
use crate::location::{LocationBound, LocationScope};

/// How many times a commit that lost a race is retried before answering 409.
const COMMIT_MAX_RETRIES: u32 = 10;
/// Base delay for commit retry backoff.
const COMMIT_BASE_BACKOFF: Duration = Duration::from_millis(5);
/// Upper bound on commit retry backoff.
const COMMIT_MAX_BACKOFF: Duration = Duration::from_millis(320);
/// Tables of one transaction whose metadata is read and written at once.
const PREPARE_CONCURRENCY: usize = 8;
/// How long a purge request waits for its files to go before answering anyway.
const PURGE_WAIT: Duration = Duration::from_secs(10);
/// How long closing waits for file deletions, and then for the registry.
const CLOSE_WAIT: Duration = Duration::from_secs(10);

/// Which of the two things a name can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An Iceberg table.
    Table,
    /// An Iceberg view.
    View,
}

/// One pointer to move, or to create.
#[derive(Debug, Clone)]
pub struct Swap {
    /// The resource.
    pub ident: TableIdent,
    /// The metadata location the change was computed from. `None` creates the
    /// entry, and the name must then be free of tables and views alike.
    pub expected: Option<String>,
    /// The metadata location to point at.
    pub next: String,
    /// Storage this entry starts to own, when that changes.
    pub claim: Option<String>,
    /// Labels a created table carries from its first moment.
    pub labels: Labels,
}

/// Why a [`Registry::swap`] did not succeed.
#[derive(Debug)]
pub enum SwapError {
    /// Nothing was written.
    Refused(Error),
    /// The registry failed while committing, so the pointers may have moved.
    Unknown(Error),
}

impl From<Error> for SwapError {
    fn from(e: Error) -> Self {
        Self::Refused(e)
    }
}

/// What the shared implementation needs beside the registry itself.
#[derive(Debug)]
pub struct Shared {
    /// Reads and writes metadata files.
    pub file_io: FileIO,
    /// Captured at construction, so a catalog built outside a runtime fails there.
    pub runtime: Runtime,
    /// The warehouse root, without a trailing slash.
    pub warehouse: String,
    /// How far a resource's location may sit from its name.
    pub scope: LocationScope,
    /// File deletions that outlive the request that started them.
    cleanup: TaskTracker,
    /// Table metadata by the location of its file.
    ///
    /// The registry says which file is current on every request, and a metadata
    /// file never changes once written, so what is here is never stale. It
    /// spares the object store a read, and this server a parse, on every load,
    /// plan, signature and commit of a table in use.
    documents: moka::sync::Cache<String, TableMetadataRef>,
}

/// Memory the parsed metadata kept by a catalog may take, as [`weight`] counts.
const DOCUMENTS_BYTES: u64 = 64 * 1024 * 1024;

/// About how many bytes a parsed document occupies. Snapshots dominate: each
/// carries a summary of a dozen or more strings.
fn weight(metadata: &TableMetadata) -> u32 {
    let columns: usize = (metadata.schemas_iter())
        .map(|schema| schema.field_id_to_name_map().len())
        .sum();
    let properties: usize = (metadata.properties().iter())
        .map(|(key, value)| key.len() + value.len() + 64)
        .sum();
    let bytes = 1024
        + metadata.snapshots().len() * 2048
        + metadata.metadata_log().len() * 256
        + columns * 512
        + properties;
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

impl Shared {
    /// The parts shared by both backends, for one warehouse.
    pub fn new(warehouse: &str) -> Result<Self> {
        Ok(Self {
            file_io: super::file_io::build_file_io()?,
            runtime: Runtime::try_current()?,
            warehouse: warehouse.trim_end_matches('/').to_string(),
            scope: LocationScope::default(),
            cleanup: TaskTracker::new(),
            documents: moka::sync::Cache::builder()
                .max_capacity(DOCUMENTS_BYTES)
                .weigher(|location: &String, metadata: &TableMetadataRef| {
                    weight(metadata).saturating_add(location.len() as u32)
                })
                .build(),
        })
    }
}

/// Where the pointers live. Implemented by each backend and by nothing else.
///
/// A lost race is [`ErrorKind::CatalogCommitConflicts`] marked retryable; that
/// mark is what the retry loop reads.
#[async_trait]
pub trait Registry: Debug + Send + Sync {
    /// Files, runtime and warehouse.
    fn shared(&self) -> &Shared;

    /// Direct children of `parent`, which exists, or the top-level namespaces,
    /// each with its stored properties: its owner is among them.
    async fn child_namespaces(
        &self,
        parent: Option<&NamespaceIdent>,
        page: &PageRequest,
    ) -> Result<Page<Namespace>>;
    /// A namespace's properties, or `None` when there is no such namespace.
    async fn namespace(&self, ns: &NamespaceIdent) -> Result<Option<HashMap<String, String>>>;
    /// Adds a namespace whose parent must exist.
    async fn insert_namespace(
        &self,
        ns: &NamespaceIdent,
        properties: &HashMap<String, String>,
    ) -> Result<()>;
    /// Runs [`edit_properties`](super::store::edit_properties) on a namespace's
    /// properties, reading and writing them in one transaction. Returns the keys
    /// removed.
    async fn edit_namespace(
        &self,
        ns: &NamespaceIdent,
        removals: Vec<String>,
        updates: HashMap<String, String>,
    ) -> Result<Vec<String>>;
    /// Removes an empty namespace.
    async fn remove_namespace(&self, ns: &NamespaceIdent) -> Result<()>;

    /// Names in a namespace that exists.
    async fn names(
        &self,
        kind: Kind,
        ns: &NamespaceIdent,
        page: &PageRequest,
    ) -> Result<Page<TableIdent>>;
    /// The current metadata location.
    async fn pointer(&self, kind: Kind, ident: &TableIdent) -> Result<Option<String>>;
    /// Moves every pointer, or none.
    async fn swap(&self, kind: Kind, swaps: Vec<Swap>) -> std::result::Result<(), SwapError>;
    /// Whether `location` overlaps storage owned by anything but `owner`.
    async fn location_taken(&self, owner: &TableIdent, location: &str) -> Result<bool>;
    /// Moves an entry to another name, which must be free.
    async fn rename(&self, kind: Kind, src: &TableIdent, dest: &TableIdent) -> Result<()>;
    /// Removes an entry and releases its storage. With `expected`, only while
    /// the entry still points there; losing that race is a retryable conflict.
    async fn remove(&self, kind: Kind, ident: &TableIdent, expected: Option<&str>) -> Result<()>;

    /// A table's labels and grants.
    async fn governance(&self, table: &TableIdent) -> Result<Governance>;
    /// The labels of those of `names` that carry any.
    async fn labels(
        &self,
        ns: &NamespaceIdent,
        names: Vec<String>,
    ) -> Result<HashMap<String, Labels>>;
    /// Edits them atomically.
    async fn edit_governance(&self, table: &TableIdent, edit: GovernanceEdit)
    -> Result<Governance>;
    /// Every table that carries grants.
    async fn all_governed(&self) -> Result<Vec<(TableIdent, Governance)>>;

    /// Proves the registry answers.
    async fn probe(&self) -> Result<()>;
    /// Releases the file lock or the connections.
    async fn release(&self);
}

/// A commit whose metadata file is written and whose pointer has not moved.
struct Prepared {
    ident: TableIdent,
    /// The version the commit builds on. `None` creates the table.
    base_location: Option<String>,
    claim: Option<String>,
    metadata: TableMetadata,
    metadata_location: String,
    expired: Vec<MetadataLog>,
}

impl Prepared {
    fn swap(&self) -> Swap {
        Swap {
            ident: self.ident.clone(),
            expected: self.base_location.clone(),
            next: self.metadata_location.clone(),
            claim: self.claim.clone(),
            labels: Labels::default(),
        }
    }
}

/// What a readiness check asks the store about.
///
/// For a warehouse that is a whole bucket, a key inside it: the storage library
/// refuses a URL without a path, and answers for a bucket's root without asking
/// the store. The key need not exist; the store has to answer.
fn probe_path(warehouse: &str) -> String {
    match warehouse.split_once("://") {
        Some((scheme, rest)) if scheme != "file" && !rest.contains('/') => {
            format!("{warehouse}/.rustberg-probe")
        }
        _ => warehouse.to_string(),
    }
}

// The message of a not-found or already-exists error is the name alone: the
// REST error adds the sentence clients match on ("Table does not exist: …").

pub(super) fn not_found(ident: &TableIdent) -> Error {
    Error::new(ErrorKind::TableNotFound, ident.to_string())
}

pub(super) fn name_taken(ident: &TableIdent) -> Error {
    Error::new(ErrorKind::TableAlreadyExists, ident.to_string())
}

pub(super) fn namespace_not_found(ns: &NamespaceIdent) -> Error {
    Error::new(ErrorKind::NamespaceNotFound, ns.join("."))
}

/// Runs `attempt` until it does not lose a race, for a bounded number of tries.
async fn retrying<T, F>(mut attempt: impl FnMut() -> F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let mut tries = 0;
    loop {
        match attempt().await {
            Err(e)
                if e.kind() == ErrorKind::CatalogCommitConflicts
                    && e.retryable()
                    && tries + 1 < COMMIT_MAX_RETRIES =>
            {
                let backoff = commit_backoff(tries);
                tracing::debug!(tries, ?backoff, error = %e, "Lost a race, retrying");
                tokio::time::sleep(backoff).await;
                tries += 1;
            }
            outcome => return outcome,
        }
    }
}

pub(super) fn lost_race(ident: &TableIdent) -> Error {
    Error::new(
        ErrorKind::CatalogCommitConflicts,
        format!("{ident} was changed by another writer during this operation"),
    )
    .with_retryable(true)
}

/// Names no other resource: the caller may not be allowed to know it exists.
pub(super) fn location_overlap(ident: &TableIdent, location: &str) -> Error {
    Error::new(
        ErrorKind::DataInvalid,
        format!(
            "The location '{location}' for {ident} overlaps the storage of another table or \
             view. Credentials are scoped to a location, so two resources may not share one \
             or nest. A namespace and a table whose names spell the same path — `a.b` as a \
             namespace and `b` in `a` — collide this way too."
        ),
    )
}

/// Exponential backoff with full jitter, so writers that collided once do not
/// wake together and collide again.
fn commit_backoff(attempt: u32) -> Duration {
    COMMIT_BASE_BACKOFF
        .saturating_mul(1u32 << attempt.min(6))
        .min(COMMIT_MAX_BACKOFF)
        .mul_f64(rand::random::<f64>().clamp(0.0, 1.0))
}

/// The steps of the protocol, over any registry.
#[async_trait]
trait Protocol: Registry {
    /// The table as its pointer has it now.
    async fn loaded(&self, table: &TableIdent) -> Result<Table> {
        let location = self
            .pointer(Kind::Table, table)
            .await?
            .ok_or_else(|| not_found(table))?;
        let metadata = self.read_table(&location).await?;
        self.table(table.clone(), metadata, location)
    }

    /// Removes a table exactly as it was when `prepare` looked at it: a commit
    /// that lands in between starts this over, and one that comes later finds
    /// no table.
    async fn take<T: Send>(
        &self,
        table: &TableIdent,
        prepare: impl for<'t> Fn(&'t Table) -> Result<T> + Send + Sync,
    ) -> Result<T> {
        retrying(|| async {
            let loaded = self.loaded(table).await?;
            let prepared = prepare(&loaded)?;
            let expected = loaded.metadata_location();
            self.remove(Kind::Table, table, expected).await?;
            Ok(prepared)
        })
        .await
    }

    /// The prefix a resource of this name may declare. Checked against the
    /// metadata the registry is about to record, never against the path a caller
    /// handed in: a file at a legitimate path may declare any location.
    fn bound(&self, ident: &TableIdent) -> LocationBound {
        let shared = self.shared();
        LocationBound::new(
            shared.scope,
            &shared.warehouse,
            &crate::location::namespace_prefix(&shared.warehouse, ident.namespace().as_ref()),
            ident.name(),
        )
    }

    async fn require_namespace(&self, ns: &NamespaceIdent) -> Result<()> {
        match self.namespace(ns).await? {
            Some(_) => Ok(()),
            None => Err(namespace_not_found(ns)),
        }
    }

    async fn require_free(&self, kind: Kind, ident: &TableIdent) -> Result<()> {
        self.require_namespace(ident.namespace()).await?;
        match self.pointer(kind, ident).await? {
            Some(_) => Err(name_taken(ident)),
            None => Ok(()),
        }
    }

    async fn require_entry(&self, kind: Kind, ident: &TableIdent) -> Result<()> {
        match self.pointer(kind, ident).await? {
            Some(_) => Ok(()),
            None => Err(not_found(ident)),
        }
    }

    /// Where a new resource goes when its creator names no location:
    /// `<warehouse>/<namespace…>/<name>`, or that with a unique suffix when the
    /// storage is still owned by something that was renamed away from the name.
    async fn default_location(&self, ident: &TableIdent) -> Result<String> {
        let canonical = crate::location::table_location(
            &self.shared().warehouse,
            ident.namespace().as_ref(),
            ident.name(),
        );
        Ok(if self.location_taken(ident, &canonical).await? {
            format!("{canonical}-{}", uuid::Uuid::new_v4())
        } else {
            canonical
        })
    }

    /// The table at `location`, whose document is remembered for the next reader.
    fn table(
        &self,
        ident: TableIdent,
        metadata: TableMetadataRef,
        location: String,
    ) -> Result<Table> {
        let shared = self.shared();
        shared.documents.insert(location.clone(), metadata.clone());
        Table::builder()
            .runtime(shared.runtime.clone())
            .identifier(ident)
            .metadata(metadata)
            .metadata_location(location)
            .file_io(shared.file_io.clone())
            .build()
    }

    async fn read_table(&self, location: &str) -> Result<TableMetadataRef> {
        if let Some(known) = self.shared().documents.get(location) {
            return Ok(known);
        }
        self.read_table_file(location).await
    }

    async fn read_table_file(&self, location: &str) -> Result<TableMetadataRef> {
        let metadata = TableMetadata::read_from(&self.shared().file_io, location).await?;
        Ok(Arc::new(metadata))
    }

    /// `ViewMetadata` has no reader or writer of its own, unlike `TableMetadata`.
    async fn read_view(&self, location: &str) -> Result<ViewMetadata> {
        let bytes = self.shared().file_io.new_input(location)?.read().await?;
        serde_json::from_slice(&bytes).map_err(|e| {
            Error::new(
                ErrorKind::Unexpected,
                format!("Failed to parse view metadata at {location}: {e}"),
            )
        })
    }

    async fn write_view(&self, metadata: &ViewMetadata, location: &str) -> Result<()> {
        let json = serde_json::to_vec(metadata).map_err(|e| {
            Error::new(
                ErrorKind::Unexpected,
                format!("Failed to serialize view metadata: {e}"),
            )
        })?;
        self.shared()
            .file_io
            .new_output(location)?
            .write(json.into())
            .await
    }

    /// Deletes metadata files nothing points at. A failure leaves an orphan and
    /// a warning; the caller's own outcome stands.
    async fn discard(&self, locations: Vec<String>) {
        for location in locations {
            if let Err(e) = self.shared().file_io.delete(&location).await {
                tracing::warn!(%location, error = %e, "Could not delete an unreferenced metadata file");
            }
        }
    }

    /// Swaps pointers to files this request wrote, deleting them when refused.
    async fn publish(&self, kind: Kind, swaps: Vec<Swap>) -> Result<()> {
        let written = swaps.iter().map(|swap| swap.next.clone()).collect();
        match self.swap(kind, swaps).await {
            Ok(()) => Ok(()),
            Err(SwapError::Refused(e)) => {
                self.discard(written).await;
                Err(e)
            }
            Err(SwapError::Unknown(e)) => Err(e),
        }
    }

    /// Adopts metadata the caller wrote. Refused or not, the file is theirs.
    async fn adopt(&self, kind: Kind, swap: Swap) -> Result<()> {
        match self.swap(kind, vec![swap]).await {
            Ok(()) => Ok(()),
            Err(SwapError::Refused(e) | SwapError::Unknown(e)) => Err(e),
        }
    }

    /// A new table's first metadata document. Nothing is written.
    async fn first_metadata(
        &self,
        ident: &TableIdent,
        creation: TableCreation,
    ) -> Result<TableMetadata> {
        self.require_free(Kind::Table, ident).await?;

        let location = match creation.location.clone() {
            Some(location) => location,
            None => self.default_location(ident).await?,
        };
        // Asked again when the entry is written; here it keeps a refused create
        // from writing into storage that belongs to somebody else.
        if self.location_taken(ident, &location).await? {
            return Err(location_overlap(ident, &location));
        }

        Ok(TableMetadataBuilder::from_table_creation(TableCreation {
            location: Some(location),
            ..creation
        })?
        .build()?
        .metadata)
    }

    /// What a commit is applied to: the current document, or the first one of a
    /// table the commit creates.
    async fn base(&self, commit: &TableCommit) -> Result<(TableMetadata, Option<String>)> {
        let ident = &commit.table;
        let Some(location) = self.pointer(Kind::Table, ident).await? else {
            if !commit.creates() {
                return Err(not_found(ident));
            }
            self.require_namespace(ident.namespace()).await?;
            let location = match initial::location(&commit.updates) {
                Some(location) => {
                    self.bound(ident).ensure_created(location)?;
                    location.trim_end_matches('/').to_string()
                }
                None => self.default_location(ident).await?,
            };
            return Ok((initial::document(ident, location, &commit.updates)?, None));
        };

        match self.read_table(&location).await {
            Ok(base) => Ok((Arc::unwrap_or_clone(base), Some(location))),
            // The file may be gone because another writer expired this version
            // since the pointer was read.
            Err(e) => Err(
                if self.pointer(Kind::Table, ident).await?.as_ref() == Some(&location) {
                    e
                } else {
                    lost_race(ident)
                },
            ),
        }
    }

    /// Checks one commit against current state and writes its metadata file.
    async fn prepare(&self, commit: &TableCommit) -> Result<Prepared> {
        let ident = &commit.table;
        let (base, base_location) = self.base(commit).await?;

        // Requirements describe the catalog's state, which for a create is nothing.
        let current = base_location.is_some().then_some(&base);
        for requirement in &commit.requirements {
            super::store::check_requirement(requirement, current)?;
        }
        super::store::reject_changed_uuid(ident, base.uuid(), commit.assigned_uuids())?;
        super::store::reject_stale_row_lineage(ident, &base, &commit.updates)?;
        super::store::reject_erased_column_names(ident, &base, &commit.updates)?;
        self.bound(ident)
            .ensure_commit(base.location(), &commit.updates)?;

        let table_location = base.location().to_string();
        // A created table has no earlier version to log. Re-applying what its first
        // document was built from is a no-op: the builder reuses an identical
        // schema, spec or sort order.
        let mut builder = base.into_builder(base_location.clone());
        for update in &commit.updates {
            builder = update.clone().apply(builder)?;
        }
        let built = builder.build()?;
        let claim = (base_location.is_none() || built.metadata.location() != table_location)
            .then(|| built.metadata.location().to_string());
        if let Some(location) = &claim
            && self.location_taken(ident, location).await?
        {
            return Err(location_overlap(ident, location));
        }

        let metadata_location = match &base_location {
            Some(current) => metadata_file::next_table(current, &built.metadata)?,
            None => metadata_file::first_table(&built.metadata)?,
        };
        built
            .metadata
            .write_to(&self.shared().file_io, &metadata_location)
            .await?;

        Ok(Prepared {
            ident: ident.clone(),
            base_location,
            claim,
            metadata: built.metadata,
            metadata_location: metadata_location.to_string(),
            expired: built.expired_metadata_logs,
        })
    }

    async fn try_commit(&self, commits: &[TableCommit]) -> Result<Vec<Table>> {
        let pending: Vec<_> = commits.iter().map(|commit| self.prepare(commit)).collect();
        let attempts: Vec<Result<Prepared>> = stream::iter(pending)
            .buffered(PREPARE_CONCURRENCY)
            .collect()
            .await;

        let mut prepared = Vec::with_capacity(attempts.len());
        let mut refused = None;
        for attempt in attempts {
            match attempt {
                Ok(one) => prepared.push(one),
                Err(e) => {
                    refused.get_or_insert(e);
                }
            }
        }
        if let Some(e) = refused {
            self.discard(prepared.into_iter().map(|p| p.metadata_location).collect())
                .await;
            return Err(e);
        }

        self.publish(Kind::Table, prepared.iter().map(Prepared::swap).collect())
            .await?;

        let shared = self.shared();
        let mut tables = Vec::with_capacity(prepared.len());
        for done in prepared {
            let table = self.table(done.ident, Arc::new(done.metadata), done.metadata_location)?;
            // Not awaited: the commit has landed, and a deletion cannot change its
            // answer. Closing the catalog waits for them.
            if purge::expires_metadata(table.metadata()) && !done.expired.is_empty() {
                let table = table.clone();
                shared.cleanup.spawn(async move {
                    purge::delete_expired_metadata(&table, &done.expired).await;
                });
            }
            tables.push(table);
        }
        Ok(tables)
    }
}

impl<R: Registry + ?Sized> Protocol for R {}

#[async_trait]
impl<R: Registry> CatalogStore for R {
    async fn close(&self) {
        let cleanup = &self.shared().cleanup;
        cleanup.close();
        if tokio::time::timeout(CLOSE_WAIT, cleanup.wait())
            .await
            .is_err()
        {
            tracing::warn!(
                remaining = cleanup.len(),
                "Closed the catalog before every file deletion finished; the files left are orphans"
            );
        }
        // A query that never answers must not keep the process from ending.
        if tokio::time::timeout(CLOSE_WAIT, self.release())
            .await
            .is_err()
        {
            tracing::warn!("Closed the catalog while an operation was still using it");
        }
    }

    async fn list_namespaces(
        &self,
        parent: Option<&NamespaceIdent>,
        page: &PageRequest,
    ) -> Result<Page<Namespace>> {
        if let Some(parent) = parent {
            self.require_namespace(parent).await?;
        }
        self.child_namespaces(parent, page).await
    }

    async fn create_namespace(
        &self,
        namespace: &NamespaceIdent,
        properties: HashMap<String, String>,
    ) -> Result<Namespace> {
        self.insert_namespace(namespace, &properties).await?;
        Ok(Namespace::with_properties(namespace.clone(), properties))
    }

    async fn get_namespace(&self, namespace: &NamespaceIdent) -> Result<Namespace> {
        let properties = self
            .namespace(namespace)
            .await?
            .ok_or_else(|| namespace_not_found(namespace))?;
        Ok(Namespace::with_properties(namespace.clone(), properties))
    }

    async fn namespace_exists(&self, namespace: &NamespaceIdent) -> Result<bool> {
        Ok(self.namespace(namespace).await?.is_some())
    }

    async fn update_namespace(
        &self,
        namespace: &NamespaceIdent,
        removals: Vec<String>,
        updates: HashMap<String, String>,
    ) -> Result<Vec<String>> {
        self.edit_namespace(namespace, removals, updates).await
    }

    async fn drop_namespace(&self, namespace: &NamespaceIdent) -> Result<()> {
        self.remove_namespace(namespace).await
    }

    async fn list_tables(
        &self,
        namespace: &NamespaceIdent,
        page: &PageRequest,
    ) -> Result<Page<TableIdent>> {
        self.require_namespace(namespace).await?;
        self.names(Kind::Table, namespace, page).await
    }

    async fn create_table(
        &self,
        namespace: &NamespaceIdent,
        creation: TableCreation,
    ) -> Result<Table> {
        self.create_labelled_table(namespace, creation, Labels::default())
            .await
    }

    async fn create_labelled_table(
        &self,
        namespace: &NamespaceIdent,
        creation: TableCreation,
        labels: Labels,
    ) -> Result<Table> {
        let ident = TableIdent::new(namespace.clone(), creation.name.clone());
        let metadata = self.first_metadata(&ident, creation).await?;
        let metadata_location = metadata_file::first_table(&metadata)?;
        metadata
            .write_to(&self.shared().file_io, &metadata_location)
            .await?;
        let metadata_location = metadata_location.to_string();
        let swap = Swap {
            ident: ident.clone(),
            expected: None,
            next: metadata_location.clone(),
            claim: Some(metadata.location().to_string()),
            labels,
        };
        self.publish(Kind::Table, vec![swap]).await?;
        self.table(ident, Arc::new(metadata), metadata_location)
    }

    async fn stage_create_table(
        &self,
        namespace: &NamespaceIdent,
        creation: TableCreation,
    ) -> Result<Table> {
        let ident = TableIdent::new(namespace.clone(), creation.name.clone());
        let metadata = self.first_metadata(&ident, creation).await?;
        let shared = self.shared();
        Table::builder()
            .runtime(shared.runtime.clone())
            .identifier(ident)
            .metadata(metadata)
            .file_io(shared.file_io.clone())
            .build()
    }

    async fn load_table(&self, table: &TableIdent) -> Result<Table> {
        self.loaded(table).await
    }

    async fn table_governance(&self, table: &TableIdent) -> Result<Governance> {
        self.governance(table).await
    }

    async fn table_labels(
        &self,
        namespace: &NamespaceIdent,
        names: Vec<String>,
    ) -> Result<HashMap<String, Labels>> {
        self.labels(namespace, names).await
    }

    async fn update_governance(
        &self,
        table: &TableIdent,
        edit: GovernanceEdit,
    ) -> Result<Governance> {
        self.edit_governance(table, edit).await
    }

    async fn governed_tables(&self) -> Result<Vec<(TableIdent, Governance)>> {
        self.all_governed().await
    }

    async fn metadata_pointer(&self, table: &TableIdent) -> Result<Option<String>> {
        self.pointer(Kind::Table, table).await
    }

    async fn table_exists(&self, table: &TableIdent) -> Result<bool> {
        Ok(self.pointer(Kind::Table, table).await?.is_some())
    }

    async fn register_table(&self, table: &TableIdent, metadata_location: String) -> Result<Table> {
        self.require_free(Kind::Table, table).await?;
        // Read, not remembered: this file was written by somebody else, who may
        // have replaced it since it was last registered here.
        let metadata = self.read_table_file(&metadata_location).await?;
        self.bound(table).ensure_iceberg(metadata.location())?;
        let swap = Swap {
            ident: table.clone(),
            expected: None,
            next: metadata_location.clone(),
            claim: Some(metadata.location().to_string()),
            labels: Labels::default(),
        };
        self.adopt(Kind::Table, swap).await?;
        self.table(table.clone(), metadata, metadata_location)
    }

    async fn commit_tables_atomic(&self, commits: Vec<TableCommit>) -> Result<Vec<Table>> {
        if commits.is_empty() {
            return Ok(Vec::new());
        }

        // A lost race means another writer landed first, not that this commit is
        // invalid. A retry re-reads the table and re-checks the requirements, so
        // it succeeds only if the commit is still legitimate. A requirement that
        // failed was checked against committed state and is not retried.
        retrying(|| self.try_commit(&commits)).await
    }

    async fn rename_table(&self, src: &TableIdent, dest: &TableIdent) -> Result<()> {
        if src == dest {
            return self.require_entry(Kind::Table, src).await;
        }
        self.rename(Kind::Table, src, dest).await
    }

    async fn drop_table(&self, table: &TableIdent) -> Result<()> {
        retrying(|| self.remove(Kind::Table, table, None)).await
    }

    async fn unregister_table(&self, table: &TableIdent) -> Result<Table> {
        self.take(table, |loaded| Ok(loaded.clone())).await
    }

    /// The entry goes first: a purge that stops half-way then leaves orphans
    /// rather than a live table without its data. The files are deleted in a
    /// task of their own, so a client that hangs up or a request timeout does not
    /// stop it; the answer waits a while, so a small table is gone when it
    /// arrives.
    async fn purge_table(&self, table: &TableIdent) -> Result<()> {
        let plan = self
            .take(table, |loaded| purge::Purge::of(loaded.clone()))
            .await?;

        let deletion = self.shared().cleanup.spawn(plan.run());
        if tokio::time::timeout(PURGE_WAIT, deletion).await.is_err() {
            tracing::info!(%table, "Still deleting a purged table's files in the background");
        }
        Ok(())
    }

    async fn list_views(
        &self,
        namespace: &NamespaceIdent,
        page: &PageRequest,
    ) -> Result<Page<TableIdent>> {
        self.require_namespace(namespace).await?;
        self.names(Kind::View, namespace, page).await
    }

    async fn view_exists(&self, view: &TableIdent) -> Result<bool> {
        Ok(self.pointer(Kind::View, view).await?.is_some())
    }

    async fn load_view(&self, view: &TableIdent) -> Result<(String, ViewMetadata)> {
        let location = self
            .pointer(Kind::View, view)
            .await?
            .ok_or_else(|| not_found(view))?;
        let metadata = self.read_view(&location).await?;
        Ok((location, metadata))
    }

    async fn register_view(
        &self,
        view: &TableIdent,
        metadata_location: String,
    ) -> Result<(String, ViewMetadata)> {
        self.require_free(Kind::View, view).await?;
        let metadata = self.read_view(&metadata_location).await?;
        self.bound(view).ensure_iceberg(metadata.location())?;
        let swap = Swap {
            ident: view.clone(),
            expected: None,
            next: metadata_location.clone(),
            claim: Some(metadata.location().to_string()),
            labels: Labels::default(),
        };
        self.adopt(Kind::View, swap).await?;
        Ok((metadata_location, metadata))
    }

    async fn create_view(
        &self,
        view: &TableIdent,
        metadata: ViewMetadata,
    ) -> Result<(String, ViewMetadata)> {
        self.require_free(Kind::View, view).await?;

        // The caller builds the document, so the location it was given by
        // default is recognised by value and moved when it is still in use.
        let canonical = self.bound(view).root().to_string();
        let metadata = if metadata.location() == canonical {
            let location = self.default_location(view).await?;
            if location == canonical {
                metadata
            } else {
                metadata
                    .into_builder()
                    .set_location(location)
                    .build()?
                    .metadata
            }
        } else {
            metadata
        };
        if self.location_taken(view, metadata.location()).await? {
            return Err(location_overlap(view, metadata.location()));
        }

        let metadata_location = metadata_file::first_view(metadata.location());
        self.write_view(&metadata, &metadata_location).await?;
        let swap = Swap {
            ident: view.clone(),
            expected: None,
            next: metadata_location.clone(),
            claim: Some(metadata.location().to_string()),
            labels: Labels::default(),
        };
        self.publish(Kind::View, vec![swap]).await?;
        Ok((metadata_location, metadata))
    }

    async fn update_view(
        &self,
        view: &TableIdent,
        expected_metadata_location: &str,
        metadata: ViewMetadata,
    ) -> Result<(String, ViewMetadata)> {
        // Asked here as well as in the swap, so a commit that already lost
        // writes no file.
        match self.pointer(Kind::View, view).await? {
            None => return Err(not_found(view)),
            Some(current) if current != expected_metadata_location => {
                return Err(lost_race(view));
            }
            Some(_) => {}
        }

        let metadata_location =
            metadata_file::next_view(expected_metadata_location, metadata.location());
        self.write_view(&metadata, &metadata_location).await?;
        let swap = Swap {
            ident: view.clone(),
            expected: Some(expected_metadata_location.to_string()),
            next: metadata_location.clone(),
            // Claiming storage this view already owns changes nothing.
            claim: Some(metadata.location().to_string()),
            labels: Labels::default(),
        };
        self.publish(Kind::View, vec![swap]).await?;
        Ok((metadata_location, metadata))
    }

    async fn drop_view(&self, view: &TableIdent) -> Result<()> {
        retrying(|| self.remove(Kind::View, view, None)).await
    }

    async fn rename_view(&self, src: &TableIdent, dest: &TableIdent) -> Result<()> {
        if src == dest {
            return self.require_entry(Kind::View, src).await;
        }
        self.rename(Kind::View, src, dest).await
    }

    async fn warehouse_for(&self, _namespace: &NamespaceIdent) -> Option<String> {
        Some(self.shared().warehouse.clone())
    }

    fn namespace_prefix_for(&self, namespace: &NamespaceIdent) -> Option<String> {
        Some(crate::location::namespace_prefix(
            &self.shared().warehouse,
            namespace.as_ref(),
        ))
    }

    /// Everything. A deployment that wants an operation subtracted says so on
    /// the mount.
    fn capabilities_for(&self, _namespace: Option<&NamespaceIdent>) -> Capabilities {
        Capabilities::full()
    }

    /// Both halves have to answer: the registry holds the pointers and the
    /// warehouse holds what they point at.
    async fn storage_health_check(&self) -> Result<StorageHealthStatus> {
        let started = Instant::now();
        let warehouse = &self.shared().warehouse;
        let backend = match warehouse.split_once("://") {
            Some(("s3" | "s3a" | "s3n", _)) => "s3",
            Some(("gs" | "gcs", _)) => "gcs",
            Some(("abfs" | "abfss" | "az" | "adls", _)) => "azure",
            Some(("file", _)) | None => "file",
            Some((other, _)) => other,
        };

        if let Err(e) = self.probe().await {
            return Ok(StorageHealthStatus::unhealthy(
                backend,
                format!("Catalog registry check failed: {e}"),
            ));
        }
        Ok(
            match self.shared().file_io.exists(&probe_path(warehouse)).await {
                Ok(_) => {
                    StorageHealthStatus::healthy(backend, started.elapsed().as_millis() as u64)
                }
                Err(e) => {
                    StorageHealthStatus::unhealthy(backend, format!("Warehouse check failed: {e}"))
                }
            },
        )
    }
}

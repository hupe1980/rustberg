//! Embedded catalog backed by [redb].
//!
//! The catalog's job is to swap a pointer — a table's current metadata location
//! — atomically, under concurrent writers. redb gives exactly that: ACID
//! multi-key transactions over a single file, in pure Rust with no C
//! dependencies, so the binary still cross-compiles statically.
//!
//! # Layout
//!
//! ```text
//!   redb (registry)                    FileIO (metadata files)
//!   ├─ namespaces                      ├─ {warehouse}/db/t1/metadata/00001-….json
//!   │   n␟db            → properties   └─ {warehouse}/db/t2/metadata/00002-….json
//!   │   n␟db␟schema     → properties
//!   └─ tables
//!       t␟db␞users      → pointer + version
//!       t␟db␟schema␞evt → pointer + version
//! ```
//!
//! # Key encoding
//!
//! Namespace levels join with `␟` (0x1F) and a name is terminated with `␞`
//! (0x1E). Both are rejected by name validation, so the encoding is injective
//! and prefix scans are exact. Joining on `.` — which *is* a legal name
//! character — would make `["a.b"]` and `["a", "b"]` collide on one entry, so
//! tables created in one namespace would be visible and overwritable from the
//! other.
//!
//! # Concurrency
//!
//! redb serialises write transactions, so whatever [`Registry::swap`] reads inside
//! its transaction is still true when it writes. That is the whole concurrency
//! control: a pointer is compared and moved in one transaction. The protocol
//! around the swap is `native`'s.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use iceberg::{Error, ErrorKind, Namespace, NamespaceIdent, Result, TableIdent};
use parking_lot::RwLock;
use redb::{
    Database, DatabaseError, ReadableDatabase, ReadableTable, StorageError, TableDefinition,
    TableError,
};
use serde::{Deserialize, Serialize};

use super::native::{
    Kind, Registry, Shared, Swap, SwapError, location_overlap, lost_race, name_taken,
    namespace_not_found, not_found,
};
use super::store::{CatalogUnavailable, Entry, NAME_SEPARATOR, PART_SEPARATOR, Page, PageRequest};
use crate::governance::{Governance, GovernanceEdit, Grant};
use crate::labels::Labels;
use crate::location::{claim_ancestors, claim_end, claim_key};

/// The layout of the records in this file, as this binary reads them.
///
/// Bumped by any change to what is stored — a new relation, a renamed field, a
/// different key encoding. Symmetric with the Postgres backend's stamp, and for
/// the same reason: opening a database written by another build cannot reshape
/// it, so a relation this build expects is silently empty and a record whose
/// shape moved is silently misread or fails to parse deep inside a request.
///
/// redb being a *file* makes this more likely rather than less. The file
/// outlives the binary that wrote it, sitting in a volume somebody mounts into
/// the next image, and nothing about "table not found" points at the schema.
///
/// Not a migration target. Rustberg is pre-release and ships none; what the
/// stamp buys is a sentence naming both versions instead of a catalog that
/// appears to have lost its tables.
const SCHEMA_VERSION: u32 = 1;

/// Namespace registry: key → JSON [`NamespaceRecord`].
const NAMESPACES: TableDefinition<&str, &[u8]> = TableDefinition::new("namespaces");

/// Table registry: key → JSON [`Record`].
const TABLES: TableDefinition<&str, &[u8]> = TableDefinition::new("tables");

/// Policy revisions, keyed by zero-padded sequence so the natural key order is
/// the log order.
///
/// Padded to twenty digits — the full width of a `u64` — because redb orders
/// keys lexicographically, and `"10"` sorts before `"9"` without it.
const POLICIES: TableDefinition<&str, &[u8]> = TableDefinition::new("policy_revisions");

/// View registry: key → JSON [`Record`].
///
/// Views live in the same file and the same transaction domain as tables, so a
/// namespace cannot be dropped out from under them and a view cannot be created
/// in a namespace that is concurrently being removed.
const VIEWS: TableDefinition<&str, &[u8]> = TableDefinition::new("views");

/// Storage in use: a location's [`claim_key`] → the entry key of its owner.
///
/// Sorted, so whether a location is inside another, or contains one, is a few
/// point reads and one range read.
const LOCATIONS: TableDefinition<&str, &str> = TableDefinition::new("locations");

/// Bookkeeping about the file itself, keyed by name.
///
/// One key so far: `schema_version`. See [`SCHEMA_VERSION`].
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

/// The key under which [`SCHEMA_VERSION`] is stamped.
const SCHEMA_VERSION_KEY: &str = "schema_version";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NamespaceRecord {
    namespace: Vec<String>,
    properties: HashMap<String, String>,
}

/// A table or a view.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    namespace: Vec<String>,
    name: String,
    /// Named with a fresh UUID on every write, so comparing it is a comparison
    /// of versions.
    metadata_location: String,
    /// Every location this entry has declared, as its key in [`LOCATIONS`]. An
    /// earlier one stays claimed: its files are still part of the history.
    locations: Vec<String>,
    /// Classification, beside the pointer and never in the metadata. Carried
    /// by every rewrite of the record; written only by a label write.
    #[serde(default, skip_serializing_if = "Labels::is_empty")]
    labels: Labels,
    /// Access requests and grants, carried the same way as the labels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    grants: Vec<Grant>,
}

/// Embedded catalog over a single redb file.
pub struct RedbCatalog {
    /// `None` once closed. Every operation holds the read half while it runs, so
    /// taking the write half waits for them — and closing does not depend on
    /// who still holds a clone of the catalog.
    db: Arc<RwLock<Option<Database>>>,
    shared: Shared,
}

impl std::fmt::Debug for RedbCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbCatalog")
            .field("warehouse", &self.shared.warehouse)
            .finish_non_exhaustive()
    }
}

fn db_err(e: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Unexpected, format!("redb error: {e}"))
}

fn io_err(path: &Path, e: std::io::Error) -> Error {
    Error::new(ErrorKind::Unexpected, format!("{}: {e}", path.display()))
}

/// Why redb did not open the file, where the caller can act on it.
fn open_err(path: &Path, e: DatabaseError) -> Error {
    let path = path.display();
    match e {
        DatabaseError::DatabaseAlreadyOpen => CatalogUnavailable::InUse.error(format!(
            "The catalog {path} is in use: another process, or another application in this one, \
             has it open. One at a time can."
        )),
        DatabaseError::UpgradeRequired(_) | DatabaseError::Storage(StorageError::Corrupted(_)) => {
            CatalogUnavailable::Unreadable.error(format!("The catalog {path} cannot be read: {e}"))
        }
        // How redb says that a file is something else.
        DatabaseError::Storage(StorageError::Io(ref io))
            if io.kind() == std::io::ErrorKind::InvalidData =>
        {
            CatalogUnavailable::Unreadable.error(format!("{path} is not a catalog: {e}"))
        }
        e => Error::new(
            ErrorKind::Unexpected,
            format!("The catalog {path} did not open: {e}"),
        ),
    }
}

/// redb records each relation's types and refuses to open one as another.
fn layout_err(e: TableError) -> Error {
    match e {
        TableError::Storage(StorageError::Corrupted(_)) => {
            CatalogUnavailable::Unreadable.error(format!("The catalog is damaged: {e}"))
        }
        TableError::Storage(e) => db_err(e),
        e => CatalogUnavailable::Unreadable.error(format!(
            "This catalog file has another build's layout ({e}). Rustberg is pre-release and \
             ships no migrations: point `catalog_url` at a new directory, or move this file aside."
        )),
    }
}

/// How the catalog at `path` is named while it is being built: beside it, and
/// after it, so that another catalog in the same directory is left alone.
fn unfinished(path: &Path) -> (String, &'static str) {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    (format!(".{name}-"), ".unfinished")
}

/// Removes what a first start that was killed left behind.
fn remove_unfinished(path: &Path, dir: &Path) -> std::io::Result<()> {
    let (prefix, suffix) = unfinished(path);
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let ours = name
            .to_str()
            .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(suffix));
        if ours && entry.file_type()?.is_file() {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn json_err(e: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorKind::Unexpected,
        format!("Corrupt registry entry: {e}"),
    )
}

impl RedbCatalog {
    /// Opens (or creates) a catalog at `path`, serving `warehouse_location`.
    pub async fn open(
        path: impl AsRef<Path>,
        warehouse_location: impl Into<String>,
    ) -> Result<Self> {
        let warehouse_location = warehouse_location.into();
        let warehouse_location = Self::normalize_warehouse(&warehouse_location)?;

        // Fail fast when the warehouse scheme was not compiled in, rather than
        // on the first table write.
        super::file_io::ensure_scheme_supported(&warehouse_location)?;
        let shared = Shared::new(&warehouse_location)?;

        // Opening syncs to disk several times, which is not work for a Tokio
        // worker.
        let path = path.as_ref().to_path_buf();
        let db = tokio::task::spawn_blocking(move || Self::open_file(&path))
            .await
            .map_err(|e| Error::new(ErrorKind::Unexpected, format!("Opening failed: {e}")))??;

        Ok(Self {
            db: Arc::new(RwLock::new(Some(db))),
            shared,
        })
    }

    fn open_file(path: &Path) -> Result<Database> {
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        std::fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
        if !path.try_exists().map_err(|e| io_err(path, e))? {
            Self::create_file(path, dir)?;
        }

        let db = Database::create(path).map_err(|e| open_err(path, e))?;
        Self::prepare(&db)?;

        // Holding the catalog is what makes this safe: whoever is still building
        // one of these can no longer publish it.
        if let Err(error) = remove_unfinished(path, dir) {
            tracing::warn!(%error, "Remains of an interrupted first start were not removed");
        }
        Ok(db)
    }

    /// Builds a new catalog beside `path` and moves it there once it is complete.
    ///
    /// redb writes a new file in several steps and refuses one that stopped
    /// between them, so a process killed during its first start would otherwise
    /// leave a file that no later start can open.
    ///
    /// If another process was faster, its catalog is the one that is opened: the
    /// move does not replace a file. A file system with neither hard links nor a
    /// rename that refuses can only be asked first, so there two *first* starts
    /// at the same moment are not told apart.
    fn create_file(path: &Path, dir: &Path) -> Result<()> {
        let mut builder = tempfile::Builder::new();
        let (prefix, suffix) = unfinished(path);
        builder.prefix(&prefix).suffix(suffix);
        // The mode any new file gets, not the owner-only one of a temporary
        // file: a volume shared through a group has to stay shared.
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
        let file = builder.tempfile_in(dir).map_err(|e| io_err(dir, e))?;

        let db = Database::create(file.path()).map_err(|e| open_err(file.path(), e))?;
        Self::prepare(&db)?;
        db.close().map_err(db_err)?;

        if let Err(refused) = file.persist_noclobber(path)
            && !path.try_exists().map_err(|e| io_err(path, e))?
        {
            refused
                .file
                .persist(path)
                .map_err(|e| io_err(path, e.error))?;
        }

        // Without this a power loss can take the name away again, and every
        // commit made under it.
        #[cfg(unix)]
        std::fs::File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| io_err(dir, e))?;
        Ok(())
    }

    /// Creates every relation and stamps the file, or refuses another layout.
    ///
    /// Every table up front, so that a read-only transaction never fails on a
    /// missing one. The stamp is in the same transaction: the file carries this
    /// build's layout and says so, or neither.
    fn prepare(db: &Database) -> Result<()> {
        let txn = db.begin_write().map_err(db_err)?;
        for table in [NAMESPACES, TABLES, VIEWS, POLICIES] {
            txn.open_table(table).map_err(layout_err)?;
        }
        txn.open_table(LOCATIONS).map_err(layout_err)?;
        Self::stamp_or_check_schema(&txn)?;
        txn.commit().map_err(db_err)
    }

    /// Sets how far inside the warehouse a **registered** resource may declare
    /// its location.
    ///
    /// Defaults to [`LocationScope::Table`](crate::location::LocationScope::Table),
    /// which is what keeps a location-scoped credential a faithful enforcement
    /// of a namespace-scoped grant. Read that type before widening it.
    #[must_use]
    pub fn with_location_scope(mut self, scope: crate::location::LocationScope) -> Self {
        self.shared.scope = scope;
        self
    }

    /// Stamps a fresh database with this build's schema version, or refuses one
    /// stamped with another.
    ///
    /// Runs inside the caller's write transaction. redb serialises write
    /// transactions, so the read and the write below cannot be raced by a second
    /// process — and a second process cannot open the file at all, which is the
    /// whole reason this backend is the embedded one.
    ///
    /// An **unstamped** file is treated as this version rather than refused. A
    /// database with no relations in it is a database this call is about to
    /// create, and refusing one would make the first start fail. A file that
    /// predates the stamp and *does* hold data is the one case this cannot tell
    /// apart, and it is the pre-release case the release notes cover.
    fn stamp_or_check_schema(txn: &redb::WriteTransaction) -> Result<()> {
        let mut meta = txn.open_table(META).map_err(layout_err)?;

        let found: Option<u32> = match meta.get(SCHEMA_VERSION_KEY).map_err(db_err)? {
            Some(value) => serde_json::from_slice(value.value()).map_err(json_err)?,
            None => None,
        };

        match found {
            Some(version) if version != SCHEMA_VERSION => Err(CatalogUnavailable::Unreadable
                .error(format!(
                    "This catalog file was written with Rustberg catalog schema v{version}, \
                     and this binary reads v{SCHEMA_VERSION}. Opening it cannot reshape it, \
                     so relations this build expects would be empty and records whose shape \
                     moved would be misread — which shows up as missing tables rather than \
                     as a schema error. Rustberg is pre-release and ships no migrations: \
                     point `catalog_url` at a new file, or move this one aside."
                ))),
            Some(_) => Ok(()),
            None => {
                let encoded = serde_json::to_vec(&SCHEMA_VERSION).map_err(json_err)?;
                meta.insert(SCHEMA_VERSION_KEY, encoded.as_slice())
                    .map_err(db_err)?;
                Ok(())
            }
        }
    }

    /// Normalises a warehouse location, creating the directory for local paths.
    fn normalize_warehouse(location: &str) -> Result<String> {
        if location.contains("://") && !location.starts_with("file://") {
            return Ok(location.to_string());
        }

        let path = crate::location::path_from_url(location);
        let absolute = if Path::new(path).is_absolute() {
            std::path::PathBuf::from(path)
        } else {
            std::env::current_dir().map_err(db_err)?.join(path)
        };
        std::fs::create_dir_all(&absolute).map_err(db_err)?;

        Ok(crate::location::url_from_path(&absolute))
    }

    /// Runs a registry operation on the blocking pool.
    ///
    /// redb is synchronous, and `begin_write` blocks until any in-flight write
    /// transaction commits — including its fsync. Calling it directly from an
    /// async method would park a Tokio worker for that whole duration, and with
    /// one worker per core a handful of concurrent commits would stall the
    /// entire server, health checks included. Every redb access therefore goes
    /// through here.
    async fn blocking<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Database) -> Result<T> + Send + 'static,
    {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || match db.read().as_ref() {
            Some(db) => f(db),
            None => Err(CatalogUnavailable::closed()),
        })
        .await
        .map_err(|e| Error::new(ErrorKind::Unexpected, format!("Registry task failed: {e}")))?
    }

    fn namespace_key(ns: &NamespaceIdent) -> String {
        Self::namespace_key_of(ns.as_ref())
    }

    /// The same key, from parts that are not yet a validated identifier — a
    /// parent path sliced off the front of one, for instance.
    fn namespace_key_of(parts: &[String]) -> String {
        parts.join(&PART_SEPARATOR.to_string())
    }

    /// Prefix matching every namespace strictly beneath `ns`.
    fn namespace_child_prefix(ns: &NamespaceIdent) -> String {
        format!("{}{PART_SEPARATOR}", Self::namespace_key(ns))
    }

    fn table_key(table: &TableIdent) -> String {
        format!(
            "{}{NAME_SEPARATOR}{}",
            Self::namespace_key(&table.namespace),
            table.name
        )
    }

    /// Prefix matching every table in `ns`, and no table outside it.
    fn table_prefix(ns: &NamespaceIdent) -> String {
        format!("{}{NAME_SEPARATOR}", Self::namespace_key(ns))
    }

    /// Where a paged scan begins: the prefix, or just past the cursor.
    ///
    /// The cursor is a storage key, so resuming is a seek into the sorted index
    /// rather than a scan that counts rows and discards them. Appending `\0` —
    /// which name validation forbids — makes the bound exclusive without needing
    /// `Bound::Excluded`, and keeps the caller's cursor from being returned twice.
    ///
    /// A cursor that does not belong to this prefix is ignored rather than
    /// honoured: it would otherwise let a caller seek into another namespace's
    /// range by editing a page token.
    fn scan_start(prefix: &str, page: &PageRequest) -> String {
        match page.after.as_deref() {
            Some(cursor) if cursor.starts_with(prefix) => format!("{cursor}\0"),
            _ => prefix.to_string(),
        }
    }

    /// The least key above everything that starts with `prefix`, which ends in a
    /// separator: the same key with that separator's successor.
    ///
    /// A name contains neither separator, so nothing else lies in between. There
    /// is no last character to end the range with instead: a name may start with
    /// any of them.
    fn prefix_end(prefix: &str) -> String {
        let mut end = prefix.to_string();
        if let Some(next) = end.pop().and_then(|c| char::from_u32(c as u32 + 1)) {
            end.push(next);
        }
        end
    }

    /// Reads one entry on the blocking pool.
    async fn record(&self, kind: Kind, ident: &TableIdent) -> Result<Option<Record>> {
        let key = Self::table_key(ident);
        self.blocking(move |db| {
            let txn = db.begin_read().map_err(db_err)?;
            let entries = txn.open_table(entries(kind)).map_err(db_err)?;
            read_record(&entries, &key)
        })
        .await
    }
}

/// The table that holds one kind of entry.
fn entries(kind: Kind) -> TableDefinition<'static, &'static str, &'static [u8]> {
    match kind {
        Kind::Table => TABLES,
        Kind::View => VIEWS,
    }
}

fn read_record(
    entries: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<Option<Record>> {
    entries
        .get(key)
        .map_err(db_err)?
        .map(|value| serde_json::from_slice(value.value()).map_err(json_err))
        .transpose()
}

/// Whether anything but `owner` holds storage that overlaps `key`.
fn overlaps(
    locations: &impl ReadableTable<&'static str, &'static str>,
    owner: &str,
    key: &str,
) -> Result<bool> {
    for ancestor in claim_ancestors(key) {
        if let Some(holder) = locations.get(ancestor.as_str()).map_err(db_err)?
            && holder.value() != owner
        {
            return Ok(true);
        }
    }
    for entry in locations
        .range(key..claim_end(key).as_str())
        .map_err(db_err)?
    {
        let (_, holder) = entry.map_err(db_err)?;
        if holder.value() != owner {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Applies one swap inside the caller's transaction.
fn apply_swap(txn: &redb::WriteTransaction, kind: Kind, swap: Swap) -> Result<()> {
    let key = RedbCatalog::table_key(&swap.ident);
    let current = read_record(&txn.open_table(entries(kind)).map_err(db_err)?, &key)?;

    let mut record = match (&swap.expected, current) {
        (Some(expected), Some(current)) if current.metadata_location == *expected => current,
        (Some(_), _) => return Err(lost_race(&swap.ident)),
        (None, current) => {
            // A name holds one thing: tables and views are laid out alike, so
            // sharing one would put two resources in one directory. Checked in
            // here, with the namespace, because staging reserves nothing.
            let other = match kind {
                Kind::Table => Kind::View,
                Kind::View => Kind::Table,
            };
            let others = txn.open_table(entries(other)).map_err(db_err)?;
            if current.is_some() || others.get(key.as_str()).map_err(db_err)?.is_some() {
                return Err(name_taken(&swap.ident));
            }
            let namespaces = txn.open_table(NAMESPACES).map_err(db_err)?;
            let ns = RedbCatalog::namespace_key(swap.ident.namespace());
            if namespaces.get(ns.as_str()).map_err(db_err)?.is_none() {
                return Err(namespace_not_found(swap.ident.namespace()));
            }
            Record {
                namespace: swap.ident.namespace().as_ref().clone(),
                name: swap.ident.name().to_string(),
                metadata_location: String::new(),
                locations: Vec::new(),
                labels: swap.labels,
                grants: Vec::new(),
            }
        }
    };

    if let Some(location) = &swap.claim {
        let claim = claim_key(location);
        let mut locations = txn.open_table(LOCATIONS).map_err(db_err)?;
        if overlaps(&locations, &key, &claim)? {
            return Err(location_overlap(&swap.ident, location));
        }
        if !record.locations.contains(&claim) {
            locations
                .insert(claim.as_str(), key.as_str())
                .map_err(db_err)?;
            record.locations.push(claim);
        }
    }

    record.metadata_location = swap.next;
    let value = serde_json::to_vec(&record).map_err(json_err)?;
    txn.open_table(entries(kind))
        .map_err(db_err)?
        .insert(key.as_str(), value.as_slice())
        .map_err(db_err)?;
    Ok(())
}

#[async_trait]
impl Registry for RedbCatalog {
    fn shared(&self) -> &Shared {
        &self.shared
    }

    async fn child_namespaces(
        &self,
        parent: Option<&NamespaceIdent>,
        page: &PageRequest,
    ) -> Result<Page<Namespace>> {
        let (prefix, depth) = match parent {
            Some(p) => (Self::namespace_child_prefix(p), p.len() + 1),
            None => (String::new(), 1),
        };

        // The top level has no prefix, and so no end.
        let end = parent.map(|_| Self::prefix_end(&prefix));
        let mut start = Self::scan_start(&prefix, page);
        let probe = page.probe_limit();

        let found = self
            .blocking(move |db| {
                let txn = db.begin_read().map_err(db_err)?;
                let table = txn.open_table(NAMESPACES).map_err(db_err)?;
                let mut out: Vec<(String, NamespaceRecord)> = Vec::new();
                // One seek per child: past each one, the scan jumps over its
                // whole subtree, so a page costs its children and not their
                // descendants.
                while out.len() < probe {
                    let above = match &end {
                        Some(end) => table.range(start.as_str()..end.as_str()),
                        None => table.range(start.as_str()..),
                    };
                    let Some(entry) = above.map_err(db_err)?.next() else {
                        break;
                    };
                    let (key, value) = entry.map_err(db_err)?;
                    let child: String = key
                        .value()
                        .split(PART_SEPARATOR)
                        .take(depth)
                        .collect::<Vec<_>>()
                        .join(&PART_SEPARATOR.to_string());
                    // Resuming after a cursor lands inside that child's subtree.
                    if key.value() == child {
                        let record = serde_json::from_slice(value.value()).map_err(json_err)?;
                        out.push((child.clone(), record));
                    }
                    start = Self::prefix_end(&format!("{child}{PART_SEPARATOR}"));
                }
                Ok(out)
            })
            .await?;

        let mut rows = Vec::with_capacity(found.len());
        for (key, record) in found {
            let parts = key.split(PART_SEPARATOR).map(str::to_string).collect();
            rows.push(Entry {
                item: Namespace::with_properties(
                    NamespaceIdent::from_vec(parts)?,
                    record.properties,
                ),
                cursor: key,
            });
        }
        Ok(Page::from_probe(rows, page))
    }

    async fn namespace(&self, ns: &NamespaceIdent) -> Result<Option<HashMap<String, String>>> {
        let key = Self::namespace_key(ns);
        self.blocking(move |db| {
            let txn = db.begin_read().map_err(db_err)?;
            let table = txn.open_table(NAMESPACES).map_err(db_err)?;
            table
                .get(key.as_str())
                .map_err(db_err)?
                .map(|value| {
                    serde_json::from_slice::<NamespaceRecord>(value.value())
                        .map(|record| record.properties)
                        .map_err(json_err)
                })
                .transpose()
        })
        .await
    }

    async fn insert_namespace(
        &self,
        namespace: &NamespaceIdent,
        properties: &HashMap<String, String>,
    ) -> Result<()> {
        // A nested namespace needs its parent, or it would never appear in any
        // listing and be reachable only by exact path.
        //
        // Checked *inside* the write transaction, alongside the insert. redb
        // serialises write transactions, so that is the whole concurrency
        // control: a parent read before `begin_write` could be dropped between
        // the read and the insert, and the hole this refuses to create would
        // appear anyway. The Postgres backend gets the same guarantee from a
        // foreign key, which is why the two agree.
        let parent_key = (namespace.len() > 1)
            .then(|| Self::namespace_key_of(&namespace.as_ref()[..namespace.len() - 1]));
        let parent_display = namespace.as_ref()[..namespace.len().saturating_sub(1)].join(".");

        let key = Self::namespace_key(namespace);
        let record = NamespaceRecord {
            namespace: namespace.as_ref().clone(),
            properties: properties.clone(),
        };
        let value = serde_json::to_vec(&record).map_err(json_err)?;
        let display = namespace.join(".");

        self.blocking(move |db| {
            let txn = db.begin_write().map_err(db_err)?;
            {
                let mut table = txn.open_table(NAMESPACES).map_err(db_err)?;

                if let Some(parent_key) = &parent_key
                    && table.get(parent_key.as_str()).map_err(db_err)?.is_none()
                {
                    return Err(Error::new(
                        ErrorKind::NamespaceNotFound,
                        parent_display.clone(),
                    ));
                }

                if table.get(key.as_str()).map_err(db_err)?.is_some() {
                    return Err(Error::new(
                        ErrorKind::NamespaceAlreadyExists,
                        display.to_string(),
                    ));
                }
                table
                    .insert(key.as_str(), value.as_slice())
                    .map_err(db_err)?;
            }
            txn.commit().map_err(db_err)
        })
        .await
    }

    async fn edit_namespace(
        &self,
        ns: &NamespaceIdent,
        removals: Vec<String>,
        updates: HashMap<String, String>,
    ) -> Result<Vec<String>> {
        let key = Self::namespace_key(ns);
        let missing = namespace_not_found(ns);

        self.blocking(move |db| {
            // Read inside the write transaction, of which there is one at a
            // time: an edit of properties read earlier would undo whatever
            // landed in between.
            let txn = db.begin_write().map_err(db_err)?;
            let removed = {
                let mut table = txn.open_table(NAMESPACES).map_err(db_err)?;
                let mut record: NamespaceRecord = match table.get(key.as_str()).map_err(db_err)? {
                    Some(value) => serde_json::from_slice(value.value()).map_err(json_err)?,
                    None => return Err(missing),
                };
                let removed =
                    super::store::edit_properties(&mut record.properties, removals, updates);
                let value = serde_json::to_vec(&record).map_err(json_err)?;
                table
                    .insert(key.as_str(), value.as_slice())
                    .map_err(db_err)?;
                removed
            };
            txn.commit().map_err(db_err)?;
            Ok(removed)
        })
        .await
    }

    async fn remove_namespace(&self, namespace: &NamespaceIdent) -> Result<()> {
        let key = Self::namespace_key(namespace);
        let table_prefix = Self::table_prefix(namespace);
        let table_end = Self::prefix_end(&table_prefix);
        let child_prefix = Self::namespace_child_prefix(namespace);
        let child_end = Self::prefix_end(&child_prefix);

        let display = namespace.join(".");

        self.blocking(move |db| {
            let txn = db.begin_write().map_err(db_err)?;
            {
                let mut namespaces = txn.open_table(NAMESPACES).map_err(db_err)?;
                if namespaces.get(key.as_str()).map_err(db_err)?.is_none() {
                    return Err(Error::new(
                        ErrorKind::NamespaceNotFound,
                        display.to_string(),
                    ));
                }

                let tables = txn.open_table(TABLES).map_err(db_err)?;
                if tables
                    .range(table_prefix.as_str()..table_end.as_str())
                    .map_err(db_err)?
                    .next()
                    .is_some()
                {
                    return Err(Error::new(
                        ErrorKind::PreconditionFailed,
                        format!("Namespace {display} is not empty: it still contains tables"),
                    ));
                }

                // Views share the namespace and must block the drop for the same
                // reason tables do: a view left behind is still loadable by
                // exact path but absent from every listing.
                let views = txn.open_table(VIEWS).map_err(db_err)?;
                if views
                    .range(table_prefix.as_str()..table_end.as_str())
                    .map_err(db_err)?
                    .next()
                    .is_some()
                {
                    return Err(Error::new(
                        ErrorKind::PreconditionFailed,
                        format!("Namespace {display} is not empty: it still contains views"),
                    ));
                }

                // Dropping a parent would orphan its children: still loadable by
                // exact path, but absent from every listing.
                if namespaces
                    .range(child_prefix.as_str()..child_end.as_str())
                    .map_err(db_err)?
                    .next()
                    .is_some()
                {
                    return Err(Error::new(
                        ErrorKind::PreconditionFailed,
                        format!(
                            "Namespace {display} is not empty: it still contains child namespaces"
                        ),
                    ));
                }

                namespaces.remove(key.as_str()).map_err(db_err)?;
            }
            txn.commit().map_err(db_err)
        })
        .await
    }

    async fn names(
        &self,
        kind: Kind,
        ns: &NamespaceIdent,
        page: &PageRequest,
    ) -> Result<Page<TableIdent>> {
        let prefix = Self::table_prefix(ns);
        let end = Self::prefix_end(&prefix);
        let start = Self::scan_start(&prefix, page);
        let probe = page.probe_limit();

        // Only the keys are read: a name lives in its key, so a page costs the
        // same however much its records hold.
        let keys = self
            .blocking(move |db| {
                let txn = db.begin_read().map_err(db_err)?;
                let table = txn.open_table(entries(kind)).map_err(db_err)?;
                table
                    .range(start.as_str()..end.as_str())
                    .map_err(db_err)?
                    .take(probe)
                    .map(|entry| Ok(entry.map_err(db_err)?.0.value().to_string()))
                    .collect::<Result<Vec<String>>>()
            })
            .await?;

        let rows = keys
            .into_iter()
            .map(|key| Entry {
                item: TableIdent::new(ns.clone(), key[prefix.len()..].to_string()),
                cursor: key,
            })
            .collect();
        Ok(Page::from_probe(rows, page))
    }

    async fn pointer(&self, kind: Kind, ident: &TableIdent) -> Result<Option<String>> {
        Ok(self
            .record(kind, ident)
            .await?
            .map(|record| record.metadata_location))
    }

    async fn swap(&self, kind: Kind, swaps: Vec<Swap>) -> std::result::Result<(), SwapError> {
        // The commit's own failure travels as a value: by then the transaction
        // may be on disk, which no error before it can be.
        let committed = self
            .blocking(move |db| {
                let txn = db.begin_write().map_err(db_err)?;
                for swap in swaps {
                    apply_swap(&txn, kind, swap)?;
                }
                Ok(txn.commit().map_err(db_err))
            })
            .await?;
        committed.map_err(SwapError::Unknown)
    }

    async fn location_taken(&self, owner: &TableIdent, location: &str) -> Result<bool> {
        let owner = Self::table_key(owner);
        let key = claim_key(location);
        self.blocking(move |db| {
            let txn = db.begin_read().map_err(db_err)?;
            overlaps(&txn.open_table(LOCATIONS).map_err(db_err)?, &owner, &key)
        })
        .await
    }

    async fn rename(&self, kind: Kind, src: &TableIdent, dest: &TableIdent) -> Result<()> {
        let (src, dest) = (src.clone(), dest.clone());
        self.blocking(move |db| {
            let (src_key, dest_key) = (Self::table_key(&src), Self::table_key(&dest));
            let txn = db.begin_write().map_err(db_err)?;
            {
                let namespaces = txn.open_table(NAMESPACES).map_err(db_err)?;
                let ns = Self::namespace_key(dest.namespace());
                if namespaces.get(ns.as_str()).map_err(db_err)?.is_none() {
                    return Err(namespace_not_found(dest.namespace()));
                }

                for held_by in [TABLES, VIEWS] {
                    let held = txn.open_table(held_by).map_err(db_err)?;
                    if held.get(dest_key.as_str()).map_err(db_err)?.is_some() {
                        return Err(name_taken(&dest));
                    }
                }

                let mut table = txn.open_table(entries(kind)).map_err(db_err)?;
                let mut record = read_record(&table, &src_key)?.ok_or_else(|| not_found(&src))?;
                record.namespace = dest.namespace().as_ref().clone();
                record.name = dest.name().to_string();

                // The files stay where they are, and so does the claim on them.
                let mut locations = txn.open_table(LOCATIONS).map_err(db_err)?;
                for claim in &record.locations {
                    locations
                        .insert(claim.as_str(), dest_key.as_str())
                        .map_err(db_err)?;
                }

                let value = serde_json::to_vec(&record).map_err(json_err)?;
                table
                    .insert(dest_key.as_str(), value.as_slice())
                    .map_err(db_err)?;
                table.remove(src_key.as_str()).map_err(db_err)?;
            }
            txn.commit().map_err(db_err)
        })
        .await
    }

    async fn remove(&self, kind: Kind, ident: &TableIdent, expected: Option<&str>) -> Result<()> {
        let ident = ident.clone();
        let expected = expected.map(str::to_string);
        self.blocking(move |db| {
            let key = Self::table_key(&ident);
            let txn = db.begin_write().map_err(db_err)?;
            {
                let mut table = txn.open_table(entries(kind)).map_err(db_err)?;
                let record = read_record(&table, &key)?.ok_or_else(|| not_found(&ident))?;
                if expected.is_some_and(|expected| expected != record.metadata_location) {
                    return Err(lost_race(&ident));
                }
                table.remove(key.as_str()).map_err(db_err)?;

                let mut locations = txn.open_table(LOCATIONS).map_err(db_err)?;
                for claim in &record.locations {
                    locations.remove(claim.as_str()).map_err(db_err)?;
                }
            }
            txn.commit().map_err(db_err)
        })
        .await
    }

    async fn governance(&self, table: &TableIdent) -> Result<Governance> {
        Ok(self
            .record(Kind::Table, table)
            .await?
            .map(|record| Governance {
                labels: record.labels,
                grants: record.grants,
            })
            .unwrap_or_default())
    }

    async fn labels(
        &self,
        ns: &NamespaceIdent,
        names: Vec<String>,
    ) -> Result<HashMap<String, Labels>> {
        let ns = ns.clone();
        self.blocking(move |db| {
            let txn = db.begin_read().map_err(db_err)?;
            let table = txn.open_table(entries(Kind::Table)).map_err(db_err)?;
            let mut out = HashMap::new();
            for name in names {
                let key = Self::table_key(&TableIdent::new(ns.clone(), name.clone()));
                if let Some(record) = read_record(&table, &key)?
                    && !record.labels.is_empty()
                {
                    out.insert(name, record.labels);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn edit_governance(
        &self,
        table: &TableIdent,
        edit: GovernanceEdit,
    ) -> Result<Governance> {
        let key = Self::table_key(table);
        let display = table.to_string();
        self.blocking(move |db| {
            let txn = db.begin_write().map_err(db_err)?;
            let governance = {
                let mut tables = txn.open_table(TABLES).map_err(db_err)?;
                let mut record: Record = match tables.get(key.as_str()).map_err(db_err)? {
                    Some(v) => serde_json::from_slice(v.value()).map_err(json_err)?,
                    None => return Err(Error::new(ErrorKind::TableNotFound, display)),
                };
                let mut governance = Governance {
                    labels: std::mem::take(&mut record.labels),
                    grants: std::mem::take(&mut record.grants),
                };
                edit(&mut governance)?;
                record.labels = governance.labels.clone();
                record.grants = governance.grants.clone();
                let value = serde_json::to_vec(&record).map_err(json_err)?;
                tables
                    .insert(key.as_str(), value.as_slice())
                    .map_err(db_err)?;
                governance
            };
            txn.commit().map_err(db_err)?;
            Ok(governance)
        })
        .await
    }

    async fn all_governed(&self) -> Result<Vec<(TableIdent, Governance)>> {
        self.blocking(|db| {
            let txn = db.begin_read().map_err(db_err)?;
            let tables = txn.open_table(TABLES).map_err(db_err)?;
            let mut out = Vec::new();
            for entry in tables.iter().map_err(db_err)? {
                let (_, value) = entry.map_err(db_err)?;
                let record: Record = serde_json::from_slice(value.value()).map_err(json_err)?;
                if record.grants.is_empty() {
                    continue;
                }
                let ident = TableIdent::new(
                    NamespaceIdent::from_vec(record.namespace)
                        .map_err(|e| Error::new(ErrorKind::DataInvalid, e.to_string()))?,
                    record.name,
                );
                out.push((
                    ident,
                    Governance {
                        labels: record.labels,
                        grants: record.grants,
                    },
                ));
            }
            Ok(out)
        })
        .await
    }

    async fn probe(&self) -> Result<()> {
        self.blocking(|db| db.begin_read().map(|_| ()).map_err(db_err))
            .await
    }

    /// Closing the database releases redb's exclusive lock on the file.
    async fn release(&self) {
        let db = self.db.clone();
        let closed = tokio::task::spawn_blocking(move || match db.write().take() {
            Some(db) => db.close().map_err(|e| e.to_string()),
            None => Ok(()),
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        if let Err(error) = closed {
            tracing::error!(%error, "Closing the catalog file failed");
        }
    }
}

/// Zero-padded sequence key, so redb's lexicographic order is the log order.
fn policy_key(sequence: u64) -> String {
    format!("{sequence:020}")
}

#[async_trait]
impl crate::auth::policy_store::PolicyStore for RedbCatalog {
    async fn current(
        &self,
    ) -> crate::error::Result<Option<crate::auth::policy_store::PolicyRevision>> {
        let found = self
            .blocking(|db| {
                let txn = db.begin_read().map_err(db_err)?;
                let table = txn.open_table(POLICIES).map_err(db_err)?;
                // Last key in order is the newest revision. Decoded into an
                // owned value before the table guard drops.
                let newest = match table.last().map_err(db_err)? {
                    Some((_, value)) => {
                        Some(serde_json::from_slice(value.value()).map_err(json_err)?)
                    }
                    None => None,
                };
                Ok(newest)
            })
            .await?;
        Ok(found)
    }

    async fn append(
        &self,
        after: u64,
        source: &str,
        author: &str,
        note: Option<&str>,
    ) -> crate::error::Result<crate::auth::policy_store::PolicyRevision> {
        use crate::auth::policy_store::{PolicyRevision, now_ms, replaced, version_of};

        let revision = PolicyRevision {
            sequence: after + 1,
            version: version_of(source),
            source: source.to_string(),
            author: author.to_string(),
            created_at_ms: now_ms(),
            note: note.map(str::to_string),
        };

        self.blocking(move |db| {
            // Checked and written in one transaction; redb has one writer.
            let txn = db.begin_write().map_err(db_err)?;
            {
                let mut table = txn.open_table(POLICIES).map_err(db_err)?;
                let newest = match table.last().map_err(db_err)? {
                    Some((_, value)) => {
                        serde_json::from_slice::<PolicyRevision>(value.value())
                            .map_err(json_err)?
                            .sequence
                    }
                    None => 0,
                };
                if newest != after {
                    return Ok(None);
                }
                let encoded = serde_json::to_vec(&revision).map_err(json_err)?;
                table
                    .insert(policy_key(revision.sequence).as_str(), encoded.as_slice())
                    .map_err(db_err)?;
            }
            txn.commit().map_err(db_err)?;
            Ok(Some(revision))
        })
        .await?
        .ok_or_else(|| replaced(after))
    }

    async fn history(
        &self,
        limit: usize,
    ) -> crate::error::Result<Vec<crate::auth::policy_store::PolicyRevisionSummary>> {
        use crate::auth::policy_store::PolicyRevision;

        let summaries = self
            .blocking(move |db| {
                let txn = db.begin_read().map_err(db_err)?;
                let table = txn.open_table(POLICIES).map_err(db_err)?;

                let mut out = Vec::new();
                // Reversed: newest first is what a history listing means.
                for entry in table.iter().map_err(db_err)?.rev().take(limit) {
                    let (_, value) = entry.map_err(db_err)?;
                    let revision: PolicyRevision =
                        serde_json::from_slice(value.value()).map_err(json_err)?;
                    out.push(revision.summary());
                }
                Ok(out)
            })
            .await?;

        Ok(summaries)
    }

    async fn get(
        &self,
        sequence: u64,
    ) -> crate::error::Result<Option<crate::auth::policy_store::PolicyRevision>> {
        let key = policy_key(sequence);
        let found = self
            .blocking(move |db| {
                let txn = db.begin_read().map_err(db_err)?;
                let table = txn.open_table(POLICIES).map_err(db_err)?;
                match table.get(key.as_str()).map_err(db_err)? {
                    Some(value) => serde_json::from_slice(value.value())
                        .map(Some)
                        .map_err(json_err),
                    None => Ok(None),
                }
            })
            .await?;
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns(parts: &[&str]) -> NamespaceIdent {
        NamespaceIdent::from_vec(parts.iter().map(|s| s.to_string()).collect()).unwrap()
    }

    fn show(key: &str) -> String {
        key.replace(PART_SEPARATOR, "<US>")
            .replace(NAME_SEPARATOR, "<RS>")
    }

    #[test]
    fn namespace_key_uses_unit_separator() {
        assert_eq!(
            show(&RedbCatalog::namespace_key(&ns(&["db", "schema"]))),
            "db<US>schema"
        );
    }

    #[test]
    fn table_key_separates_namespace_from_name() {
        let t = TableIdent::new(ns(&["db"]), "users".to_string());
        assert_eq!(show(&RedbCatalog::table_key(&t)), "db<RS>users");
    }

    /// Dots are legal in names, so joining on `.` would make these collide and
    /// let a table in one namespace be read and overwritten through the other.
    #[test]
    fn dotted_name_does_not_collide_with_nested_namespace() {
        assert_ne!(
            RedbCatalog::namespace_key(&ns(&["a.b"])),
            RedbCatalog::namespace_key(&ns(&["a", "b"]))
        );
        assert_ne!(
            RedbCatalog::table_key(&TableIdent::new(ns(&["a.b"]), "t".into())),
            RedbCatalog::table_key(&TableIdent::new(ns(&["a", "b"]), "t".into()))
        );
    }

    /// A prefix must not match a namespace that merely shares leading characters.
    #[test]
    fn table_prefix_does_not_match_siblings() {
        let prefix = RedbCatalog::table_prefix(&ns(&["db"]));
        for other in [ns(&["db2"]), ns(&["db", "schema"])] {
            let key = RedbCatalog::table_key(&TableIdent::new(other, "t".into()));
            assert!(
                !key.starts_with(&prefix),
                "prefix leaked into {}",
                show(&key)
            );
        }
    }

    #[test]
    fn namespace_child_prefix_matches_only_descendants() {
        let prefix = RedbCatalog::namespace_child_prefix(&ns(&["db"]));
        assert!(RedbCatalog::namespace_key(&ns(&["db", "schema"])).starts_with(&prefix));
        assert!(!RedbCatalog::namespace_key(&ns(&["db2"])).starts_with(&prefix));
        assert!(!RedbCatalog::namespace_key(&ns(&["db"])).starts_with(&prefix));
    }

    // ── Paging cursors ────────────────────────────────────────────────────

    #[test]
    fn a_scan_with_no_cursor_starts_at_the_prefix() {
        let request = PageRequest::first(10);
        assert_eq!(
            RedbCatalog::scan_start("acme\u{1E}", &request),
            "acme\u{1E}"
        );
    }

    #[test]
    fn a_cursor_resumes_strictly_after_itself() {
        let request = PageRequest::after("acme\u{1E}events", 10);
        // The NUL suffix makes the bound exclusive without a separate
        // `Bound::Excluded`, and cannot collide with a validated name.
        assert_eq!(
            RedbCatalog::scan_start("acme\u{1E}", &request),
            "acme\u{1E}events\0"
        );
    }

    /// A page token is client-supplied. One naming another namespace's key must
    /// not seek there — it would let a caller read across a namespace boundary by
    /// editing a token, entirely bypassing the per-row authorization filter.
    #[test]
    fn a_cursor_from_another_namespace_is_ignored() {
        let request = PageRequest::after("secrets\u{1E}salaries", 10);
        assert_eq!(
            RedbCatalog::scan_start("acme\u{1E}", &request),
            "acme\u{1E}",
            "a foreign cursor must restart the scan, not redirect it"
        );
    }
}

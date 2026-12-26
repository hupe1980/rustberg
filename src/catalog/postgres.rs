//! Postgres-backed catalog, for deployments that need more than one replica.
//!
//! The embedded [`RedbCatalog`](super::RedbCatalog) is one file on local disk,
//! and redb holds an exclusive lock on it — a second process does not degrade
//! into contention, it fails to start with "Database already open". That makes
//! redb an excellent embedded catalog and a poor clustered one: `replicas: 1`, a
//! PersistentVolume, and `strategy: Recreate`.
//!
//! This backend keeps the registry in Postgres, so every replica shares one
//! catalog and concurrency is resolved by the database.
//!
//! ```text
//!   Postgres (registry)                 FileIO (metadata files)
//!   ┌──────────────────────┐            ┌────────────────────────┐
//!   │ namespace → props    │            │ s3://…/metadata/*.json │
//!   │ table → location     │───────────▶│  written here,         │
//!   │ view  → location     │            │  read by engines       │
//!   └──────────────────────┘            └────────────────────────┘
//!        every replica
//! ```
//!
//! # Why not `iceberg-catalog-sql`
//!
//! The upstream crate exists and implements [`Catalog`] over Postgres. It cannot
//! be used here, and the reason is structural rather than a matter of taste.
//!
//! A REST catalog server receives a commit as three raw values — an identifier,
//! a list of [`TableRequirement`]s and a list of [`TableUpdate`]s — and must
//! apply exactly those. The only [`Catalog`] method that accepts them is
//! `update_table(TableCommit)`, and in iceberg-rust 0.10.1 `TableCommit`'s
//! builder carries `#[builder(build_method(vis = "pub(crate)"))]`: the type
//! cannot be constructed outside the `iceberg` crate. The sanctioned
//! alternative, `Transaction`, accepts only typed actions through the
//! `TransactionAction` trait, which is itself `pub(crate)` and so cannot be
//! implemented downstream.
//!
//! So a third-party `Catalog` can be *read* from but never *committed to* by a
//! REST server. Rustberg therefore owns this registry, exactly as it owns the
//! redb one; the protocol above the registry is shared, in `native`.

use std::collections::HashMap;

use async_trait::async_trait;
use iceberg::{Error, ErrorKind, Namespace, NamespaceIdent, Result, TableIdent};
use sqlx::postgres::{PgPoolOptions, PgRow};
use sqlx::{PgPool, Row};

use super::native::{
    Kind, Registry, Shared, Swap, SwapError, location_overlap, lost_race, name_taken,
    namespace_not_found, not_found,
};
use super::store::{Entry, PART_SEPARATOR, Page, PageRequest};
use super::v1::idempotency::{Claim, Receipt};
use crate::governance::{Governance, GovernanceEdit, Grant};
use crate::labels::Labels;
use crate::location::{claim_ancestors, claim_end, claim_key};

/// The catalog schema this binary knows how to read.
///
/// Bumped by **any** change to the relations below — a new table, a new column,
/// a changed key, a changed collation. It is not a migration target and never
/// will be while Rustberg is pre-release: it exists so that a database created
/// by a different build is refused with a sentence naming both versions, rather
/// than served with relations that are silently not there. See
/// [`PostgresCatalog::reject_a_schema_this_build_does_not_know`].
const SCHEMA_VERSION: i32 = 1;

/// Taken by a transaction that creates the schema.
const SCHEMA_LOCK: i64 = 0x7275_7374_0001;

/// Taken by a transaction that claims storage. No constraint can say "neither
/// inside nor around another row", so the check and the insert that follows it
/// have to be the only ones running. Creates and moves take it; ordinary commits
/// do not.
const LOCATION_LOCK: i64 = 0x7275_7374_0002;

/// A catalog whose registry lives in Postgres.
#[derive(Debug)]
pub struct PostgresCatalog {
    pool: PgPool,
    shared: Shared,
}

impl PostgresCatalog {
    /// Connects to `uri`, creates the schema if absent, and prepares the catalog.
    ///
    /// The schema is created with `IF NOT EXISTS` on every start rather than
    /// through a migration tool: there is one version of it, and a replica
    /// starting against an already-initialised database must be a no-op, not a
    /// conflict.
    pub async fn connect(uri: &str, warehouse_location: &str) -> Result<Self> {
        super::file_io::ensure_scheme_supported(warehouse_location)?;

        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(uri)
            .await
            .map_err(sql_err)?;

        let catalog = Self {
            pool,
            shared: Shared::new(warehouse_location)?,
        };

        catalog.create_schema().await?;
        Ok(catalog)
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

    /// Returns true if `url` names a Postgres database.
    pub fn handles(url: &str) -> bool {
        url.starts_with("postgres://") || url.starts_with("postgresql://")
    }

    /// Creates the tables and the constraints that keep them consistent.
    ///
    /// # The constraints are the concurrency control
    ///
    /// Every relationship below is a real `FOREIGN KEY`, and that is load-bearing
    /// rather than tidy. The obvious alternative — `SELECT` to check the parent
    /// exists, then `INSERT` — is wrong under Postgres's default `READ
    /// COMMITTED` isolation *even inside a transaction*: a concurrent
    /// `DROP NAMESPACE` that commits between the two statements is invisible to
    /// the reader, and the insert lands under a namespace that no longer exists.
    /// The mirror image is worse: `drop_namespace` checks for tables, a
    /// concurrent `createTable` commits, and the drop succeeds — leaving a table
    /// reachable by exact path and absent from every listing.
    ///
    /// A foreign key has no such window. Inserting a child takes a `FOR KEY
    /// SHARE` lock on the parent row, so a concurrent delete of that row blocks
    /// and then fails; deleting a parent with live children fails outright.
    /// Postgres does the serialisation that a check-then-act cannot.
    ///
    /// The redb backend gets the same guarantee for free — its write
    /// transactions are serialised — so the two backends agree, which is what
    /// the shared conformance tests assert.
    async fn create_schema(&self) -> Result<()> {
        // One statement per call: Postgres rejects multiple statements in an
        // extended-protocol query, which is what sqlx uses.
        //
        // # Every key column is `COLLATE "C"`
        //
        // Not cosmetic, and not a performance tweak. Three things depend on it:
        //
        // - **The two backends must agree.** redb is a byte-ordered B-tree, so
        //   its listings come back in byte order. A `TEXT` column takes the
        //   database's default collation, which on almost every real cluster is
        //   a locale — and a locale orders `Ä` next to `A`, ignores punctuation
        //   at the primary level, and changes between glibc releases. The
        //   conformance tests assert the two backends page identically; without
        //   `"C"` that holds only for names this repository happens to test.
        //
        // - **The separator must not be ignorable.** [`PART_SEPARATOR`] is
        //   U+001F, a control character, which locale collations treat as
        //   *completely ignorable*: `a␟b` and `ab` compare equal at every
        //   strength. Under the default deterministic collation a bytewise
        //   tie-break saves uniqueness — but ordering still interleaves a
        //   namespace's children with unrelated names, and under a
        //   non-deterministic ICU collation the primary key would reject one of
        //   two genuinely distinct namespaces.
        //
        // - **Keyset pagination is `name > $cursor`.** That is only a total
        //   order under a deterministic collation, and only the *same* order as
        //   `ORDER BY name` if both use one collation. A locale that sorts two
        //   distinct names equal makes the cursor skip rows or stall on them.
        //
        // Byte order also makes every index here directly usable for the range
        // scans the listings do, with no collation-aware comparison per row.
        //
        // One transaction under one lock: replicas start together, and
        // `IF NOT EXISTS` alone lets two of them race into a duplicate-key error.
        let mut tx = self.pool.begin().await.map_err(sql_err)?;
        lock(&mut tx, SCHEMA_LOCK).await?;
        Self::reject_a_schema_this_build_does_not_know(&mut tx).await?;

        for statement in [
            // `parent` is the namespace one level up, or NULL for a root. It
            // serves two things a separator-counting `LIKE` does badly: finding
            // direct children, which is an index seek rather than a scan over
            // every namespace, and refusing to drop a namespace that has any,
            // which is the self-reference and is checked by the database.
            "CREATE TABLE IF NOT EXISTS rustberg_namespaces (
                 name       TEXT COLLATE \"C\" PRIMARY KEY,
                 parent     TEXT COLLATE \"C\" REFERENCES rustberg_namespaces (name),
                 properties JSONB NOT NULL DEFAULT '{}'::jsonb
             )",
            "CREATE INDEX IF NOT EXISTS rustberg_namespaces_parent
                 ON rustberg_namespaces (parent, name)",
            // Every name a namespace holds, whatever it names.
            //
            // The spec makes a name unique across tables *and* views —
            // `createTable`, `createView`, `renameTable` and `renameView` each
            // answer `409` for "the identifier already exists as a table or
            // view" — and here it is more than an interoperability rule: both
            // kinds are laid out at `<warehouse>/<namespace>/<name>`, so a
            // collision puts two different metadata documents in one directory
            // and makes a purge of the table delete the view's files.
            //
            // A shared primary key is what makes that a **constraint** rather
            // than a check. `SELECT` proving the name is free and then
            // `INSERT`ing is not sound under `READ COMMITTED`, for exactly the
            // reason the namespace foreign keys exist a few lines up.
            //
            // Separate from the two relations rather than merged into one with a
            // `kind` column, for the reason `rustberg_staged_tables` is separate:
            // a discriminator leaves every listing and load one forgotten
            // `WHERE` away from returning the other kind.
            "CREATE TABLE IF NOT EXISTS rustberg_object_names (
                 namespace TEXT COLLATE \"C\" NOT NULL
                           REFERENCES rustberg_namespaces (name),
                 name      TEXT COLLATE \"C\" NOT NULL,
                 PRIMARY KEY (namespace, name)
             )",
            // The namespace foreign key lives on `rustberg_object_names` above
            // and reaches here through it, so dropping a namespace that still
            // holds anything fails on that row rather than on this one.
            "CREATE TABLE IF NOT EXISTS rustberg_tables (
                 namespace                  TEXT COLLATE \"C\" NOT NULL,
                 name                       TEXT COLLATE \"C\" NOT NULL,
                 metadata_location          TEXT NOT NULL,
                 -- Classification beside the pointer, never in the metadata.
                 -- Commits update the pointer columns only, so they keep it.
                 labels                     JSONB NOT NULL DEFAULT '{}'::jsonb,
                 -- Access requests and grants, kept the same way.
                 grants                     JSONB NOT NULL DEFAULT '[]'::jsonb,
                 PRIMARY KEY (namespace, name),
                 FOREIGN KEY (namespace, name)
                     REFERENCES rustberg_object_names (namespace, name)
                     ON DELETE CASCADE
             )",
            // Storage in use, one row per location a table or view has declared,
            // keyed so that everything inside a location starts with its key.
            // A move keeps the earlier row: those files are still part of the
            // history. Goes with the name that holds it.
            "CREATE TABLE IF NOT EXISTS rustberg_locations (
                 location  TEXT COLLATE \"C\" PRIMARY KEY,
                 namespace TEXT COLLATE \"C\" NOT NULL,
                 name      TEXT COLLATE \"C\" NOT NULL,
                 FOREIGN KEY (namespace, name)
                     REFERENCES rustberg_object_names (namespace, name)
                     ON DELETE CASCADE
             )",
            // Without it, every drop and rename would scan the locations.
            "CREATE INDEX IF NOT EXISTS rustberg_locations_owner
                 ON rustberg_locations (namespace, name)",
            // Staged tables live in their own table, not behind a flag on
            // `rustberg_tables`. Every listing, load and existence check reads
            // that table, and a `staged` column would put each of them one
            // forgotten `WHERE` away from exposing a table that does not exist
            // yet. Separation makes that impossible rather than merely unlikely.
            //
            // `ON DELETE CASCADE`, unlike its siblings: a staged table is not a
            // table, and a client that never committed one has no claim on the
            // name. Dropping the namespace takes the staging notes with it, so
            // nothing can later be promoted into a namespace that is gone.
            "CREATE TABLE IF NOT EXISTS rustberg_staged_tables (
                 namespace         TEXT COLLATE \"C\" NOT NULL
                                   REFERENCES rustberg_namespaces (name)
                                   ON DELETE CASCADE,
                 name              TEXT COLLATE \"C\" NOT NULL,
                 metadata_location TEXT NOT NULL,
                 PRIMARY KEY (namespace, name)
             )",
            // Policy revisions: append-only, ordered by sequence. Editing a
            // revision in place would make an old audit record's
            // `policy_set_version` name something that no longer exists.
            "CREATE TABLE IF NOT EXISTS rustberg_policy_revisions (
                 sequence      BIGINT PRIMARY KEY,
                 version       TEXT NOT NULL,
                 source        TEXT NOT NULL,
                 author        TEXT NOT NULL,
                 created_at_ms BIGINT NOT NULL,
                 note          TEXT
             )",
            "CREATE TABLE IF NOT EXISTS rustberg_views (
                 namespace                  TEXT COLLATE \"C\" NOT NULL,
                 name                       TEXT COLLATE \"C\" NOT NULL,
                 metadata_location          TEXT NOT NULL,
                 PRIMARY KEY (namespace, name),
                 FOREIGN KEY (namespace, name)
                     REFERENCES rustberg_object_names (namespace, name)
                     ON DELETE CASCADE
             )",
            // Idempotency receipts, shared so that replicas agree. Held
            // in-process only, a retry that landed on another replica would
            // execute twice — the one thing the key exists to prevent, on the
            // deployment shape that has replicas at all.
            //
            // `status IS NULL` is a claim: an attempt is running, and until
            // `expires_at_ms` the key is its own. See `catalog::v1::idempotency`.
            "CREATE TABLE IF NOT EXISTS rustberg_idempotency (
                 key           TEXT COLLATE \"C\" PRIMARY KEY,
                 fingerprint   BYTEA NOT NULL,
                 status        INTEGER,
                 body          BYTEA,
                 expires_at_ms BIGINT NOT NULL
             )",
            "CREATE INDEX IF NOT EXISTS rustberg_idempotency_expiry
                 ON rustberg_idempotency (expires_at_ms)",
        ] {
            sqlx::query(statement)
                .execute(&mut *tx)
                .await
                .map_err(sql_err)?;
        }

        tx.commit().await.map_err(sql_err)
    }

    /// Refuses to serve a database this build's schema does not describe.
    ///
    /// `CREATE TABLE IF NOT EXISTS` is the right shape for a replica coming up
    /// against an already-initialised database, and it cannot reshape one: a
    /// relation added later is created empty while the rows that belong in it
    /// stay where they were, a column added later is simply absent. That
    /// surfaces as tables reporting themselves missing, which points at nothing.
    ///
    /// A stamp asks the question once and covers every future change, where a
    /// detector per change is a list somebody has to remember to extend.
    ///
    /// Refused rather than migrated: Rustberg is pre-release and ships no
    /// migrations, and recreating the database is the only answer that is safe
    /// without knowing how the existing rows got there. What matters is that the
    /// operator is told, in a sentence naming both versions.
    async fn reject_a_schema_this_build_does_not_know(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<()> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS rustberg_schema_version (
                 id          BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
                 version     INTEGER NOT NULL,
                 created_by  TEXT NOT NULL,
                 created_at_ms BIGINT NOT NULL
             )",
        )
        .execute(&mut **tx)
        .await
        .map_err(sql_err)?;

        // Claims the stamp only if nothing has claimed it. `ON CONFLICT DO
        // NOTHING` rather than a read followed by a write, because several
        // replicas start at once and the check-then-act between them is the same
        // race the foreign keys above exist to avoid.
        sqlx::query(
            "INSERT INTO rustberg_schema_version (id, version, created_by, created_at_ms)
             VALUES (TRUE, $1, $2, $3)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(SCHEMA_VERSION)
        .bind(env!("CARGO_PKG_VERSION"))
        .bind(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64,
        )
        .execute(&mut **tx)
        .await
        .map_err(sql_err)?;

        let (found, created_by): (i32, String) =
            sqlx::query_as("SELECT version, created_by FROM rustberg_schema_version WHERE id")
                .fetch_one(&mut **tx)
                .await
                .map_err(sql_err)?;

        if found != SCHEMA_VERSION {
            return Err(Error::new(
                ErrorKind::Unexpected,
                format!(
                    "This database was created with Rustberg catalog schema v{found} (by \
                     version {created_by}), and this binary serves schema v{SCHEMA_VERSION}. \
                     `CREATE TABLE IF NOT EXISTS` cannot reshape an existing database, so \
                     serving it would mean reading relations and columns that are not there \
                     — which shows up as missing tables rather than as a schema error. \
                     Rustberg is pre-release and ships no migrations: point \
                     `catalog.url` at a fresh database, or drop the `rustberg_*` \
                     relations in this one and start again."
                ),
            ));
        }

        Ok(())
    }

    fn namespace_key(ns: &NamespaceIdent) -> String {
        ns.as_ref().join(&PART_SEPARATOR.to_string())
    }

    fn key_to_namespace(key: &str) -> NamespaceIdent {
        NamespaceIdent::from_vec(key.split(PART_SEPARATOR).map(str::to_string).collect())
            .unwrap_or_else(|_| NamespaceIdent::new(key.to_string()))
    }

    /// A storage key rendered the way a client wrote it, for an error message.
    fn key_to_display(key: &str) -> String {
        Self::key_to_namespace(key).join(".")
    }

    /// What is still inside a namespace whose drop the database refused.
    ///
    /// Best-effort and for the error message only — the refusal has already
    /// been decided by the constraint. A query that fails here yields the
    /// generic wording rather than turning a `409` into a `500`.
    async fn describe_occupants(&self, key: &str) -> &'static str {
        for (query, what) in [
            (
                "SELECT 1 AS present FROM rustberg_namespaces WHERE parent = $1 LIMIT 1",
                "child namespaces",
            ),
            (
                "SELECT 1 AS present FROM rustberg_tables WHERE namespace = $1 LIMIT 1",
                "tables",
            ),
            (
                "SELECT 1 AS present FROM rustberg_views WHERE namespace = $1 LIMIT 1",
                "views",
            ),
        ] {
            if let Ok(Some(_)) = sqlx::query(query)
                .bind(key)
                .fetch_optional(&self.pool)
                .await
            {
                return what;
            }
        }
        "other objects"
    }

    /// Claims `name` in `namespace_key` for a table or a view.
    ///
    /// `Ok(false)` when the name is already taken — by either kind, which is the
    /// point. The insert *is* the decision: two concurrent creates both reach
    /// here and only one wins the primary key, so nothing has to be checked
    /// first and nothing can be raced in between.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NamespaceNotFound`] when the namespace is gone — reported by
    /// the foreign key rather than by a `SELECT`, because a `SELECT` proving it
    /// still exists is stale the moment it returns.
    async fn claim_name(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        ident: &TableIdent,
    ) -> Result<()> {
        let claimed = sqlx::query(
            "INSERT INTO rustberg_object_names (namespace, name)
             VALUES ($1, $2) ON CONFLICT (namespace, name) DO NOTHING",
        )
        .bind(Self::namespace_key(ident.namespace()))
        .bind(ident.name())
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            if is_foreign_key_violation(&e) {
                namespace_not_found(ident.namespace())
            } else {
                sql_err(e)
            }
        })?;

        if claimed.rows_affected() == 0 {
            return Err(name_taken(ident));
        }
        Ok(())
    }

    /// Whether anything but `owner` holds storage that overlaps `location`.
    async fn overlaps<'e>(
        db: impl sqlx::PgExecutor<'e>,
        owner: &TableIdent,
        location: &str,
    ) -> Result<bool> {
        let key = claim_key(location);
        sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM rustberg_locations
                 WHERE (location = ANY($1) OR (location >= $2 AND location < $3))
                   AND (namespace, name) <> ($4, $5)
             )",
        )
        .bind(claim_ancestors(&key))
        .bind(&key)
        .bind(claim_end(&key))
        .bind(Self::namespace_key(owner.namespace()))
        .bind(owner.name())
        .fetch_one(db)
        .await
        .map_err(sql_err)
    }

    /// Applies one swap inside the caller's transaction.
    async fn apply_swap(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        kind: Kind,
        swap: &Swap,
    ) -> Result<()> {
        let ident = &swap.ident;
        let ns = Self::namespace_key(ident.namespace());
        let relation = relation(kind);

        match &swap.expected {
            Some(expected) => {
                // One statement, so there is no window: Postgres locks the row
                // and re-evaluates the predicate against what is committed.
                let moved = sqlx::query(&format!(
                    "UPDATE {relation} SET metadata_location = $4
                     WHERE namespace = $1 AND name = $2 AND metadata_location = $3"
                ))
                .bind(&ns)
                .bind(ident.name())
                .bind(expected)
                .bind(&swap.next)
                .execute(&mut **tx)
                .await
                .map_err(sql_err)?;
                if moved.rows_affected() == 0 {
                    return Err(lost_race(ident));
                }
            }
            None => {
                Self::claim_name(tx, ident).await?;
                sqlx::query(&format!(
                    "INSERT INTO {relation} (namespace, name, metadata_location)
                     VALUES ($1, $2, $3)"
                ))
                .bind(&ns)
                .bind(ident.name())
                .bind(&swap.next)
                .execute(&mut **tx)
                .await
                .map_err(sql_err)?;

                if kind == Kind::Table {
                    if !swap.labels.is_empty() {
                        sqlx::query(
                            "UPDATE rustberg_tables SET labels = $3
                             WHERE namespace = $1 AND name = $2",
                        )
                        .bind(&ns)
                        .bind(ident.name())
                        .bind(sqlx::types::Json(&swap.labels))
                        .execute(&mut **tx)
                        .await
                        .map_err(sql_err)?;
                    }
                    // A table is never both staged and real.
                    sqlx::query(
                        "DELETE FROM rustberg_staged_tables WHERE namespace = $1 AND name = $2",
                    )
                    .bind(&ns)
                    .bind(ident.name())
                    .execute(&mut **tx)
                    .await
                    .map_err(sql_err)?;
                }
            }
        }

        if let Some(location) = &swap.claim {
            if Self::overlaps(&mut **tx, ident, location).await? {
                return Err(location_overlap(ident, location));
            }
            // A conflict is this entry's own row: `overlaps` excludes the rest.
            sqlx::query(
                "INSERT INTO rustberg_locations (location, namespace, name)
                 VALUES ($1, $2, $3) ON CONFLICT (location) DO NOTHING",
            )
            .bind(claim_key(location))
            .bind(&ns)
            .bind(ident.name())
            .execute(&mut **tx)
            .await
            .map_err(sql_err)?;
        }
        Ok(())
    }
}

#[async_trait]
impl Registry for PostgresCatalog {
    fn shared(&self) -> &Shared {
        &self.shared
    }

    async fn child_namespaces(
        &self,
        parent: Option<&NamespaceIdent>,
        page: &PageRequest,
    ) -> Result<Page<Namespace>> {
        let parent_key = parent.map(Self::namespace_key);

        // "Direct children only" is the `parent` column, so this is an index
        // seek on `(parent, name)`. A `LIKE` prefix plus a separator count
        // computed with `length(replace(...))` is what no index can serve, and
        // would make every listing read every namespace in the catalog.
        //
        // `IS NOT DISTINCT FROM` rather than `=`, because the roots have a NULL
        // parent and `NULL = NULL` is not true.
        let rows = sqlx::query(
            "SELECT name, properties FROM rustberg_namespaces \
             WHERE parent IS NOT DISTINCT FROM $1 \
               AND ($2::text IS NULL OR name > $2) \
             ORDER BY name LIMIT $3",
        )
        .bind(parent_key.as_deref())
        .bind(page.after.as_deref())
        .bind(page.probe_limit() as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(sql_err)?;

        let entries = rows
            .into_iter()
            .map(|r| {
                let key: String = r.get("name");
                let properties = serde_json::from_value(r.get("properties")).map_err(json_err)?;
                Ok(Entry {
                    item: Namespace::with_properties(Self::key_to_namespace(&key), properties),
                    cursor: key,
                })
            })
            .collect::<Result<_>>()?;

        Ok(Page::from_probe(entries, page))
    }

    async fn namespace(&self, ns: &NamespaceIdent) -> Result<Option<HashMap<String, String>>> {
        let row: Option<(sqlx::types::Json<HashMap<String, String>>,)> =
            sqlx::query_as("SELECT properties FROM rustberg_namespaces WHERE name = $1")
                .bind(Self::namespace_key(ns))
                .fetch_optional(&self.pool)
                .await
                .map_err(sql_err)?;
        Ok(row.map(|(properties,)| properties.0))
    }

    async fn insert_namespace(
        &self,
        namespace: &NamespaceIdent,
        properties: &HashMap<String, String>,
    ) -> Result<()> {
        // A nested namespace requires its parent, so the tree cannot grow holes.
        // That is the self-reference on `parent`, not a check here: a `SELECT`
        // proving the parent exists is stale the instant it returns, and the
        // window it leaves is a namespace dropped between the check and the
        // insert.
        let parent = namespace
            .as_ref()
            .split_last()
            .filter(|(_, rest)| !rest.is_empty())
            .map(|(_, rest)| NamespaceIdent::from_vec(rest.to_vec()))
            .transpose()?
            .map(|parent| Self::namespace_key(&parent));

        let inserted = sqlx::query(
            "INSERT INTO rustberg_namespaces (name, parent, properties) VALUES ($1, $2, $3)
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(Self::namespace_key(namespace))
        .bind(parent.as_deref())
        .bind(serde_json::to_value(properties).map_err(json_err)?)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if is_foreign_key_violation(&e) {
                Error::new(
                    ErrorKind::NamespaceNotFound,
                    format!(
                        "Parent namespace not found: {}",
                        parent
                            .as_deref()
                            .map_or_else(String::new, Self::key_to_display)
                    ),
                )
            } else {
                sql_err(e)
            }
        })?;

        if inserted.rows_affected() == 0 {
            return Err(Error::new(
                ErrorKind::NamespaceAlreadyExists,
                namespace.join(".").to_string(),
            ));
        }

        Ok(())
    }

    async fn edit_namespace(
        &self,
        namespace: &NamespaceIdent,
        removals: Vec<String>,
        updates: HashMap<String, String>,
    ) -> Result<Vec<String>> {
        let key = Self::namespace_key(namespace);
        let mut tx = self.pool.begin().await.map_err(sql_err)?;

        // The row lock makes the next edit wait and read this one's result.
        let row =
            sqlx::query("SELECT properties FROM rustberg_namespaces WHERE name = $1 FOR UPDATE")
                .bind(&key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(sql_err)?
                .ok_or_else(|| namespace_not_found(namespace))?;
        let mut properties: HashMap<String, String> =
            serde_json::from_value(row.get("properties")).map_err(json_err)?;
        let removed = super::store::edit_properties(&mut properties, removals, updates);

        sqlx::query("UPDATE rustberg_namespaces SET properties = $2 WHERE name = $1")
            .bind(&key)
            .bind(serde_json::to_value(&properties).map_err(json_err)?)
            .execute(&mut *tx)
            .await
            .map_err(sql_err)?;
        tx.commit().await.map_err(sql_err)?;

        Ok(removed)
    }

    /// Drops a namespace, provided nothing lives in it.
    ///
    /// "Nothing lives in it" is enforced by the foreign keys, not by the
    /// `SELECT`s below. A check-then-delete has a window — a `createTable` that
    /// commits between the two is invisible to a `READ COMMITTED` reader — and
    /// what falls into it is a table under a namespace that no longer exists:
    /// loadable by exact path, absent from every listing, and impossible to drop
    /// through the API.
    ///
    /// So the delete is simply attempted, and the constraint refuses it. The
    /// queries run only *afterwards*, to turn `foreign_key_violation` into a
    /// sentence naming what is still in there — which the constraint cannot say
    /// and the caller needs to hear.
    async fn remove_namespace(&self, namespace: &NamespaceIdent) -> Result<()> {
        let key = Self::namespace_key(namespace);

        let mut tx = self.pool.begin().await.map_err(sql_err)?;

        let exists = sqlx::query("SELECT 1 AS present FROM rustberg_namespaces WHERE name = $1")
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(sql_err)?;
        if exists.is_none() {
            return Err(Error::new(
                ErrorKind::NamespaceNotFound,
                namespace.join(".").to_string(),
            ));
        }

        // Staged tables cascade with the namespace — they are not tables, and a
        // client that never committed one has no claim on the name.
        let deleted = sqlx::query("DELETE FROM rustberg_namespaces WHERE name = $1")
            .bind(&key)
            .execute(&mut *tx)
            .await;

        match deleted {
            Ok(_) => {
                tx.commit().await.map_err(sql_err)?;
                Ok(())
            }
            Err(e) if is_foreign_key_violation(&e) => {
                // The transaction is poisoned by the failed statement, so the
                // diagnostic runs on a fresh connection. It is allowed to be
                // approximate: the refusal already happened, and this only
                // decides which noun the message uses.
                tx.rollback().await.ok();
                Err(Error::new(
                    ErrorKind::PreconditionFailed,
                    format!(
                        "Namespace {} is not empty: it still contains {}",
                        namespace.join("."),
                        self.describe_occupants(&key).await
                    ),
                ))
            }
            Err(e) => Err(sql_err(e)),
        }
    }

    /// Keyset pagination: resume from the last name rather than `OFFSET`, so
    /// page N costs the same as page 1 and a concurrent insert cannot shift rows
    /// across a page boundary.
    async fn names(
        &self,
        kind: Kind,
        ns: &NamespaceIdent,
        page: &PageRequest,
    ) -> Result<Page<TableIdent>> {
        let names: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT name FROM {} \
             WHERE namespace = $1 AND ($2::text IS NULL OR name > $2) \
             ORDER BY name LIMIT $3",
            relation(kind)
        ))
        .bind(Self::namespace_key(ns))
        .bind(page.after.as_deref())
        .bind(page.probe_limit() as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(sql_err)?;

        let rows = names
            .into_iter()
            .map(|name| Entry {
                item: TableIdent::new(ns.clone(), name.clone()),
                cursor: name,
            })
            .collect();
        Ok(Page::from_probe(rows, page))
    }

    async fn pointer(&self, kind: Kind, ident: &TableIdent) -> Result<Option<String>> {
        sqlx::query_scalar(&format!(
            "SELECT metadata_location FROM {} WHERE namespace = $1 AND name = $2",
            relation(kind)
        ))
        .bind(Self::namespace_key(ident.namespace()))
        .bind(ident.name())
        .fetch_optional(&self.pool)
        .await
        .map_err(sql_err)
    }

    async fn swap(&self, kind: Kind, mut swaps: Vec<Swap>) -> std::result::Result<(), SwapError> {
        // Rows are locked in one global order, not the order the client listed
        // the tables in: `{A, B}` against `{B, A}` would otherwise deadlock.
        swaps.sort_by_cached_key(|swap| {
            (
                Self::namespace_key(swap.ident.namespace()),
                swap.ident.name().to_string(),
            )
        });

        let mut tx = self.pool.begin().await.map_err(sql_err)?;
        if swaps.iter().any(|swap| swap.claim.is_some()) {
            // First, before any row lock, for the same reason.
            lock(&mut tx, LOCATION_LOCK).await?;
        }
        for swap in &swaps {
            Self::apply_swap(&mut tx, kind, swap).await?;
        }

        match tx.commit().await {
            Ok(()) => Ok(()),
            // An answer from the server is a rollback; no answer is no answer.
            Err(e) if e.as_database_error().is_some() => Err(SwapError::Refused(sql_err(e))),
            Err(e) => Err(SwapError::Unknown(sql_err(e))),
        }
    }

    async fn location_taken(&self, owner: &TableIdent, location: &str) -> Result<bool> {
        Self::overlaps(&self.pool, owner, location).await
    }

    async fn rename(&self, kind: Kind, src: &TableIdent, dest: &TableIdent) -> Result<()> {
        let (src_ns, dest_ns) = (
            Self::namespace_key(src.namespace()),
            Self::namespace_key(dest.namespace()),
        );
        let mut tx = self.pool.begin().await.map_err(sql_err)?;
        // The collision check, for tables and views alike, and through its
        // foreign key the check that the destination namespace exists.
        Self::claim_name(&mut tx, dest).await?;

        // The files stay where they are, and so does the claim on them.
        for relation in [relation(kind), "rustberg_locations"] {
            let moved = sqlx::query(&format!(
                "UPDATE {relation} SET namespace = $3, name = $4
                 WHERE namespace = $1 AND name = $2"
            ))
            .bind(&src_ns)
            .bind(src.name())
            .bind(&dest_ns)
            .bind(dest.name())
            .execute(&mut *tx)
            .await
            .map_err(sql_err)?;
            if moved.rows_affected() == 0 {
                return Err(not_found(kind, src));
            }
        }

        // Last: releasing the old name cascades to whatever still holds it.
        sqlx::query("DELETE FROM rustberg_object_names WHERE namespace = $1 AND name = $2")
            .bind(&src_ns)
            .bind(src.name())
            .execute(&mut *tx)
            .await
            .map_err(sql_err)?;
        tx.commit().await.map_err(sql_err)
    }

    /// Releasing the name cascades to the row and its locations. Guarded on the
    /// relation, so dropping a table against a *view* of that name reports the
    /// table missing rather than deleting the view.
    async fn remove(&self, kind: Kind, ident: &TableIdent, expected: Option<&str>) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(sql_err)?;
        // Locked before it is compared: a commit moves the pointer in this row.
        let current: Option<(String,)> = sqlx::query_as(&format!(
            "SELECT metadata_location FROM {} WHERE namespace = $1 AND name = $2 FOR UPDATE",
            relation(kind)
        ))
        .bind(Self::namespace_key(ident.namespace()))
        .bind(ident.name())
        .fetch_optional(&mut *tx)
        .await
        .map_err(sql_err)?;
        let Some((current,)) = current else {
            return Err(not_found(kind, ident));
        };
        if expected.is_some_and(|expected| expected != current) {
            return Err(lost_race(ident));
        }

        sqlx::query("DELETE FROM rustberg_object_names WHERE namespace = $1 AND name = $2")
            .bind(Self::namespace_key(ident.namespace()))
            .bind(ident.name())
            .execute(&mut *tx)
            .await
            .map_err(sql_err)?;
        tx.commit().await.map_err(sql_err)
    }

    async fn staged(&self, ident: &TableIdent) -> Result<Option<String>> {
        sqlx::query_scalar(
            "SELECT metadata_location FROM rustberg_staged_tables
             WHERE namespace = $1 AND name = $2",
        )
        .bind(Self::namespace_key(ident.namespace()))
        .bind(ident.name())
        .fetch_optional(&self.pool)
        .await
        .map_err(sql_err)
    }

    /// Overwrites an earlier staging of the name: staging reserves nothing, and
    /// refusing would strand a client that retried after a timeout.
    async fn stage(&self, ident: &TableIdent, metadata_location: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO rustberg_staged_tables (namespace, name, metadata_location)
             VALUES ($1, $2, $3)
             ON CONFLICT (namespace, name)
             DO UPDATE SET metadata_location = EXCLUDED.metadata_location",
        )
        .bind(Self::namespace_key(ident.namespace()))
        .bind(ident.name())
        .bind(metadata_location)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if is_foreign_key_violation(&e) {
                namespace_not_found(ident.namespace())
            } else {
                sql_err(e)
            }
        })?;
        Ok(())
    }

    async fn governance(&self, table: &TableIdent) -> Result<Governance> {
        let row: Option<(sqlx::types::Json<Labels>, sqlx::types::Json<Vec<Grant>>)> =
            sqlx::query_as(
                "SELECT labels, grants FROM rustberg_tables WHERE namespace = $1 AND name = $2",
            )
            .bind(Self::namespace_key(&table.namespace))
            .bind(table.name())
            .fetch_optional(&self.pool)
            .await
            .map_err(sql_err)?;
        Ok(row
            .map(|(labels, grants)| Governance {
                labels: labels.0,
                grants: grants.0,
            })
            .unwrap_or_default())
    }

    async fn edit_governance(
        &self,
        table: &TableIdent,
        edit: GovernanceEdit,
    ) -> Result<Governance> {
        let mut tx = self.pool.begin().await.map_err(sql_err)?;
        // The row lock serialises concurrent edits: two approvals of one
        // request cannot both read it pending.
        let row: Option<(sqlx::types::Json<Labels>, sqlx::types::Json<Vec<Grant>>)> =
            sqlx::query_as(
                "SELECT labels, grants FROM rustberg_tables \
                 WHERE namespace = $1 AND name = $2 FOR UPDATE",
            )
            .bind(Self::namespace_key(&table.namespace))
            .bind(table.name())
            .fetch_optional(&mut *tx)
            .await
            .map_err(sql_err)?;
        let Some((labels, grants)) = row else {
            return Err(Error::new(ErrorKind::TableNotFound, format!("{table}")));
        };
        let mut governance = Governance {
            labels: labels.0,
            grants: grants.0,
        };
        edit(&mut governance)?;
        sqlx::query(
            "UPDATE rustberg_tables SET labels = $3, grants = $4 \
             WHERE namespace = $1 AND name = $2",
        )
        .bind(Self::namespace_key(&table.namespace))
        .bind(table.name())
        .bind(sqlx::types::Json(&governance.labels))
        .bind(sqlx::types::Json(&governance.grants))
        .execute(&mut *tx)
        .await
        .map_err(sql_err)?;
        tx.commit().await.map_err(sql_err)?;
        Ok(governance)
    }

    async fn all_governed(&self) -> Result<Vec<(TableIdent, Governance)>> {
        let rows: Vec<(
            String,
            String,
            sqlx::types::Json<Labels>,
            sqlx::types::Json<Vec<Grant>>,
        )> = sqlx::query_as(
            "SELECT namespace, name, labels, grants FROM rustberg_tables \
             WHERE grants <> '[]'::jsonb ORDER BY namespace, name",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(sql_err)?;
        Ok(rows
            .into_iter()
            .map(|(namespace, name, labels, grants)| {
                (
                    TableIdent::new(Self::key_to_namespace(&namespace), name),
                    Governance {
                        labels: labels.0,
                        grants: grants.0,
                    },
                )
            })
            .collect())
    }

    async fn probe(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(sql_err)?;
        Ok(())
    }

    async fn release(&self) {
        self.pool.close().await;
    }
}

/// Postgres SQLSTATEs that mean "retry the whole transaction".
///
/// `40001` is a serialization failure and `40P01` a detected deadlock. Postgres
/// reports both by aborting one transaction, and in both cases the transaction
/// was not wrong — it lost a race. Mapping them to `CatalogCommitConflicts` puts
/// them on the commit-retry path instead of surfacing a 500 for what is an
/// ordinary concurrent-writer outcome.
const RETRYABLE_SQLSTATES: &[&str] = &["40001", "40P01"];

/// SQLSTATE for `foreign_key_violation`.
///
/// Every relationship in the schema is a real constraint (see
/// [`create_schema`](PostgresCatalog::create_schema)), so this is the code that
/// arrives when a namespace is dropped out from under a create, or a namespace
/// with live tables is dropped. It is an ordinary answer to the caller, never a
/// server fault, so it never becomes a `500`.
const FOREIGN_KEY_VIOLATION: &str = "23503";

/// Whether `e` is Postgres refusing to break a foreign key.
fn is_foreign_key_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code.as_ref() == FOREIGN_KEY_VIOLATION)
}

fn sql_err(e: sqlx::Error) -> Error {
    if matches!(e, sqlx::Error::PoolClosed) {
        return super::CatalogClosed::error();
    }
    let lost_a_race = e
        .as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| RETRYABLE_SQLSTATES.contains(&code.as_ref()));
    let kind = if lost_a_race {
        ErrorKind::CatalogCommitConflicts
    } else {
        ErrorKind::Unexpected
    };
    Error::new(kind, format!("Postgres catalog error: {e}")).with_retryable(lost_a_race)
}

/// Holds `key` until the transaction ends.
async fn lock(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, key: i64) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&mut **tx)
        .await
        .map_err(sql_err)?;
    Ok(())
}

/// The relation that holds one kind of entry.
fn relation(kind: Kind) -> &'static str {
    match kind {
        Kind::Table => "rustberg_tables",
        Kind::View => "rustberg_views",
    }
}

fn json_err(e: serde_json::Error) -> Error {
    Error::new(ErrorKind::Unexpected, format!("Malformed metadata: {e}"))
}

#[async_trait]
impl crate::auth::policy_store::PolicyStore for PostgresCatalog {
    async fn current(
        &self,
    ) -> crate::error::Result<Option<crate::auth::policy_store::PolicyRevision>> {
        let row = sqlx::query(
            "SELECT sequence, version, source, author, created_at_ms, note
             FROM rustberg_policy_revisions
             ORDER BY sequence DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(sql_err)?;

        Ok(row.map(|r| policy_revision_from_row(&r)))
    }

    async fn append(
        &self,
        source: &str,
        author: &str,
        note: Option<&str>,
    ) -> crate::error::Result<crate::auth::policy_store::PolicyRevision> {
        use crate::auth::policy_store::{PolicyRevision, now_ms, version_of};

        let version = version_of(source);
        let created_at_ms = now_ms() as i64;

        // The sequence is chosen inside the insert, from the table itself, so
        // two replicas appending at the same instant cannot pick the same one:
        // the primary key rejects the loser, which then retries against the new
        // maximum. A `SELECT max()` followed by an `INSERT` would race.
        for _ in 0..8 {
            let inserted = sqlx::query(
                "INSERT INTO rustberg_policy_revisions
                     (sequence, version, source, author, created_at_ms, note)
                 SELECT COALESCE(MAX(sequence), 0) + 1, $1, $2, $3, $4, $5
                 FROM rustberg_policy_revisions
                 ON CONFLICT (sequence) DO NOTHING
                 RETURNING sequence",
            )
            .bind(&version)
            .bind(source)
            .bind(author)
            .bind(created_at_ms)
            .bind(note)
            .fetch_optional(&self.pool)
            .await
            .map_err(sql_err)?;

            if let Some(row) = inserted {
                return Ok(PolicyRevision {
                    sequence: row.get::<i64, _>("sequence") as u64,
                    version,
                    source: source.to_string(),
                    author: author.to_string(),
                    created_at_ms: created_at_ms as u64,
                    note: note.map(str::to_string),
                });
            }
        }

        Err(crate::error::AppError::Internal(
            "Could not append a policy revision: too many concurrent writers".to_string(),
        ))
    }

    async fn history(
        &self,
        limit: usize,
    ) -> crate::error::Result<Vec<crate::auth::policy_store::PolicyRevisionSummary>> {
        let rows = sqlx::query(
            "SELECT sequence, version, source, author, created_at_ms, note
             FROM rustberg_policy_revisions
             ORDER BY sequence DESC LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(sql_err)?;

        Ok(rows
            .iter()
            .map(|r| policy_revision_from_row(r).summary())
            .collect())
    }

    async fn get(
        &self,
        sequence: u64,
    ) -> crate::error::Result<Option<crate::auth::policy_store::PolicyRevision>> {
        let row = sqlx::query(
            "SELECT sequence, version, source, author, created_at_ms, note
             FROM rustberg_policy_revisions WHERE sequence = $1",
        )
        .bind(sequence as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(sql_err)?;

        Ok(row.map(|r| policy_revision_from_row(&r)))
    }
}

fn policy_revision_from_row(row: &PgRow) -> crate::auth::policy_store::PolicyRevision {
    crate::auth::policy_store::PolicyRevision {
        sequence: row.get::<i64, _>("sequence") as u64,
        version: row.get("version"),
        source: row.get("source"),
        author: row.get("author"),
        created_at_ms: row.get::<i64, _>("created_at_ms") as u64,
        note: row.get("note"),
    }
}

/// Idempotency receipts, shared by every replica on one database.
///
/// Expired rows are pruned opportunistically on write, a bounded batch at a
/// time: the table only grows with mutations that carried a key, and a separate
/// sweeper would be one more moving part for a few hundred rows.
#[async_trait]
impl crate::catalog::v1::idempotency::SharedIdempotencyStore for PostgresCatalog {
    async fn claim(
        &self,
        key: &str,
        fingerprint: &[u8; 32],
        lease: std::time::Duration,
    ) -> std::result::Result<Claim, String> {
        let now = crate::auth::policy_store::now_ms() as i64;
        let until = now.saturating_add(lease.as_millis() as i64);

        // One statement decides it: the key is free, or was left to expire.
        let held = sqlx::query(
            "INSERT INTO rustberg_idempotency AS held (key, fingerprint, expires_at_ms)
             VALUES ($1, $2, $3)
             ON CONFLICT (key) DO UPDATE
                 SET fingerprint = EXCLUDED.fingerprint, status = NULL, body = NULL,
                     expires_at_ms = EXCLUDED.expires_at_ms
                 WHERE held.expires_at_ms <= $4",
        )
        .bind(key)
        .bind(fingerprint.as_slice())
        .bind(until)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| e.to_string())?;
        if held.rows_affected() == 1 {
            return Ok(Claim::Held(until));
        }

        let row: Option<(Vec<u8>, Option<i32>, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT fingerprint, status, body FROM rustberg_idempotency WHERE key = $1",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(match row {
            Some((found, _, _)) if found != fingerprint => Claim::Mismatch,
            Some((_, Some(status), Some(body))) => Claim::Settled(Receipt {
                status: axum::http::StatusCode::from_u16(status as u16)
                    .map_err(|_| format!("recorded status {status} is not a status code"))?,
                body: body.into(),
            }),
            // Running, or freed since the first statement: ask again.
            _ => Claim::Running,
        })
    }

    async fn finish(
        &self,
        key: &str,
        lease: i64,
        receipt: Option<&Receipt>,
        ttl: std::time::Duration,
    ) -> std::result::Result<(), String> {
        let now = crate::auth::policy_store::now_ms() as i64;

        // `expires_at_ms = lease` holds only while the claim is this attempt's.
        let query = match receipt {
            Some(receipt) => sqlx::query(
                "UPDATE rustberg_idempotency SET status = $3, body = $4, expires_at_ms = $5
                 WHERE key = $1 AND expires_at_ms = $2 AND status IS NULL",
            )
            .bind(key)
            .bind(lease)
            .bind(i32::from(receipt.status.as_u16()))
            .bind(receipt.body.as_ref())
            .bind(now.saturating_add(ttl.as_millis().min(i64::MAX as u128) as i64)),
            None => sqlx::query(
                "DELETE FROM rustberg_idempotency
                 WHERE key = $1 AND expires_at_ms = $2 AND status IS NULL",
            )
            .bind(key)
            .bind(lease),
        };
        query.execute(&self.pool).await.map_err(|e| e.to_string())?;

        let _ = sqlx::query(
            "DELETE FROM rustberg_idempotency
             WHERE key IN (
                 SELECT key FROM rustberg_idempotency WHERE expires_at_ms <= $1 LIMIT 100
             ) AND expires_at_ms <= $1",
        )
        .bind(now)
        .execute(&self.pool)
        .await;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_postgres_urls() {
        assert!(PostgresCatalog::handles("postgres://user@host/db"));
        assert!(PostgresCatalog::handles("postgresql://user@host/db"));
        assert!(!PostgresCatalog::handles("file:///var/lib/rustberg"));
        assert!(!PostgresCatalog::handles("memory://"));
    }

    /// Namespace parts join with a unit separator, never a dot. `a.b` as a
    /// single name and `a` → `b` nested must not produce the same key, or a
    /// policy written for one would silently apply to the other.
    #[test]
    fn namespace_keys_are_unambiguous() {
        let dotted = NamespaceIdent::new("a.b".to_string());
        let nested = NamespaceIdent::from_vec(vec!["a".into(), "b".into()]).unwrap();

        assert_ne!(
            PostgresCatalog::namespace_key(&dotted),
            PostgresCatalog::namespace_key(&nested)
        );
    }

    #[test]
    fn namespace_keys_round_trip() {
        let ns = NamespaceIdent::from_vec(vec!["a".into(), "b".into(), "c".into()]).unwrap();
        let key = PostgresCatalog::namespace_key(&ns);
        assert_eq!(PostgresCatalog::key_to_namespace(&key), ns);
    }
}

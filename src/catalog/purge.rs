//! Deleting the files a dropped table referenced, and nothing else.
//!
//! # Why this is not `iceberg::drop_table_data`
//!
//! Upstream's helper deletes every path the metadata names. That is right for a
//! *client*, which deletes its own table with its own credentials. A catalog
//! deletes with the **server's** storage role, using paths the caller wrote.
//!
//! [`location::LocationBound::ensure_commit`] confines the paths a commit names
//! directly. It cannot confine the **contents of a manifest** without reading
//! every manifest on every commit. A purge reads the manifests anyway, so the
//! check is here, at a string comparison per path.
//!
//! # "The table's own" is its `location`
//!
//! Not the warehouse, which is where the other tenants are. And not
//! `write.data.path` or `write.metadata.path`: a property is client-supplied, so a
//! table naming `s3://wh/other-tenant/` as its data path would escape the bound.
//!
//! # Skipping is the safe direction
//!
//! A path outside the table's location is **not deleted**, and is counted in a
//! warning. An orphaned file costs storage and can be found; deleting a file this
//! table never owned cannot be undone. A deployment that keeps data apart from
//! metadata has to remove that data itself.
//!
//! A manifest that cannot be read gets the same answer: its files cannot be
//! enumerated, so they are left and reported. The registry entry is removed
//! before the walk starts, so failing here would answer `500` for a drop that
//! already happened.
//!
//! [`location::LocationBound::ensure_commit`]: crate::location::LocationBound::ensure_commit

use std::collections::HashSet;

use futures::{StreamExt, stream};
use iceberg::spec::{MetadataLog, TableMetadata};
use iceberg::table::Table;
use iceberg::{Error, Result};

/// The table property that turns on deleting expired metadata files.
const DELETE_AFTER_COMMIT: &str = "write.metadata.delete-after-commit.enabled";

/// Table properties that may name a prefix outside the table's own location.
///
/// Read only to *warn* about them — see the module docs for why they are not
/// treated as storage the table owns.
const WRITE_PATH_PROPERTIES: [&str; 2] = ["write.data.path", "write.metadata.path"];

/// How many manifests are read at once while collecting the data files a purge
/// covers.
///
/// Matches upstream's delete concurrency, for the same reason it chose that
/// number: an object store answers these in parallel, and a serial loop over a
/// large table is the slowest part of a drop. The deletes themselves are handed
/// to `FileIO::delete_stream`, which does its own batching.
const MANIFEST_READ_CONCURRENCY: usize = 10;

/// How many files are deleted at once.
///
/// Matches the manifest read concurrency, for the same reason: an object store
/// answers these in parallel and a serial loop over a large table is the slowest
/// part of a drop.
const DELETE_CONCURRENCY: usize = 10;

/// A purge whose questions are answered: what is left cannot be refused, so the
/// catalog entry can go first.
pub(crate) struct Purge {
    table: Table,
    /// `gc.enabled`: the table's own statement that its data files are not
    /// shared with another table.
    data_files: bool,
}

impl Purge {
    /// # Errors
    ///
    /// A `gc.enabled` that does not parse. Either guess would be wrong for
    /// somebody, so the drop is refused while there is still a table to fix.
    pub(crate) fn of(table: Table) -> Result<Self> {
        let data_files = table.metadata().table_properties().gc_enabled()?;
        Ok(Self { table, data_files })
    }

    /// Deletes the files the table references, confined to its own location.
    /// What cannot be read or deleted is an orphan named in a warning.
    pub(crate) async fn run(self) {
        delete_table_files(&self.table, self.data_files).await;
    }
}

async fn delete_table_files(table: &Table, with_data_files: bool) {
    let metadata = table.metadata_ref();
    let root = metadata.location().to_string();
    warn_about_write_paths(table);

    let mut manifest_lists: HashSet<String> = HashSet::new();
    let mut manifests: HashSet<String> = HashSet::new();

    // Every snapshot, not only the current one: a purge is the end of the
    // table, so the files an expired snapshot still references are the table's
    // to remove.
    // Bounded, like the manifest reads below: unbounded would open one
    // object-store request per snapshot at once, and a table keeps every
    // snapshot until somebody expires it.
    // Cloned into owned handles (a `SnapshotRef` is an `Arc`) before the stream,
    // so each task owns its snapshot rather than borrowing the iterator's item
    // for a lifetime the combinator cannot name.
    let snapshots: Vec<iceberg::spec::SnapshotRef> = metadata.snapshots().cloned().collect();

    let loaded: Vec<(String, Option<_>)> = stream::iter(snapshots)
        .map(|snapshot| async move {
            let location = snapshot.manifest_list().to_string();
            match table.manifest_list_reader(&snapshot).load().await {
                Ok(list) => (location, Some(list)),
                // Best-effort, per the module docs: the files this list names
                // are left as orphans rather than the whole purge failing after
                // the table has already been dropped.
                Err(e) => {
                    tracing::warn!(
                        table = %table.identifier(),
                        manifest_list = %location,
                        error = %e,
                        "Could not read a manifest list while purging; the files it names \
                         are left in place"
                    );
                    (location, None)
                }
            }
        })
        .buffer_unordered(MANIFEST_READ_CONCURRENCY)
        .collect()
        .await;

    // A list still gets deleted when it was its *contents* that could not be
    // read: an unreadable manifest list is not a file this table stops owning.
    let mut unreadable = 0usize;
    for (list_location, list) in loaded {
        if !list_location.is_empty() {
            manifest_lists.insert(list_location);
        }
        match list {
            Some(list) => {
                for manifest in list.entries() {
                    manifests.insert(manifest.manifest_path.clone());
                }
            }
            None => unreadable += 1,
        }
    }

    // Data files come out of the manifests, and are the only paths here this
    // catalog never wrote itself.
    let mut skipped = 0usize;
    if with_data_files {
        let (data_files, unreadable_manifests) = read_data_file_paths(table, &manifests).await;
        unreadable += unreadable_manifests;
        skipped += delete_confined(table, &root, data_files).await;
    }

    skipped += delete_confined(table, &root, manifests).await;
    skipped += delete_confined(table, &root, manifest_lists).await;
    skipped += delete_confined(table, &root, metadata_history(table, &root).await).await;
    skipped += delete_confined(
        table,
        &root,
        metadata
            .statistics_iter()
            .map(|stats| stats.statistics_path.clone()),
    )
    .await;
    skipped += delete_confined(
        table,
        &root,
        metadata
            .partition_statistics_iter()
            .map(|stats| stats.statistics_path.clone()),
    )
    .await;

    // The pointer this catalog wrote, last, so a failure above leaves the table
    // still readable rather than dangling.
    if let Some(location) = table.metadata_location() {
        skipped += delete_confined(table, &root, [location.to_string()]).await;
    }

    if unreadable > 0 {
        tracing::warn!(
            table = %table.identifier(),
            unreadable,
            location = %root,
            "A purge could not read every manifest this table referenced, so the data \
             files those manifests name were not deleted. They are orphans now. The \
             ordinary cause is a snapshot whose files were expired outside this catalog; \
             if this names every manifest, check the catalog's read access to its own \
             warehouse."
        );
    }

    if skipped > 0 {
        // Warned rather than failed. The drop already happened — the caller
        // asked for it and was permitted — and refusing now would leave the
        // catalog entry gone and the purge half done with nothing to retry.
        tracing::warn!(
            table = %table.identifier(),
            skipped,
            location = %root,
            "A purge skipped files outside the table's own storage. They were \
             referenced by this table's metadata but do not live under it, so \
             deleting them could destroy another table's data. They are orphans \
             now and can be removed by hand."
        );
    }
}

/// Every earlier metadata file of `table`, including those its log has dropped.
///
/// `write.metadata.previous-versions-max` (default 100) trims the log, so the
/// current metadata names only the latest of them. Each earlier file still
/// carries the log it was written with, so reading the oldest one named and
/// following *its* log reaches the rest. The walk stops at a file that is gone —
/// what clean-up on commit leaves — or outside the table, or at the bound.
async fn metadata_history(table: &Table, root: &str) -> Vec<String> {
    /// A walk costs one read per `previous-versions-max` commits, so this is a
    /// hundred thousand commits at the default.
    const MAX_HOPS: usize = 1_000;

    let mut found: Vec<String> = table
        .metadata()
        .metadata_log()
        .iter()
        .map(|entry| entry.metadata_file.clone())
        .collect();
    let mut seen: HashSet<String> = found.iter().cloned().collect();
    let mut oldest = found.first().cloned();

    for _ in 0..MAX_HOPS {
        let Some(path) = oldest.take() else { break };
        if !crate::location::is_within(root, &path) {
            break;
        }
        let Ok(earlier) = TableMetadata::read_from(table.file_io(), &path).await else {
            break;
        };
        for entry in earlier.metadata_log() {
            if seen.insert(entry.metadata_file.clone()) {
                // The first new one is the oldest this file names.
                oldest.get_or_insert_with(|| entry.metadata_file.clone());
                found.push(entry.metadata_file.clone());
            }
        }
    }
    found
}

/// Whether the table asks for expired metadata files to be deleted.
pub(crate) fn expires_metadata(metadata: &TableMetadata) -> bool {
    metadata
        .properties()
        .get(DELETE_AFTER_COMMIT)
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

/// Deletes the metadata files a landed commit dropped from the table's log, when
/// the table asks for that with `write.metadata.delete-after-commit.enabled`.
///
/// `expired` is what the metadata builder removed while enforcing
/// `write.metadata.previous-versions-max`, so the log and the files cannot
/// disagree about the limit. Call it only once the pointer has moved: until then
/// the previous metadata is still the table.
///
/// Infallible: the commit has landed, and a file that could not be deleted is an
/// orphan named in a warning.
pub(crate) async fn delete_expired_metadata(table: &Table, expired: &[MetadataLog]) {
    let metadata = table.metadata();
    if !expires_metadata(metadata) {
        return;
    }

    // A registered table's log is whatever its author wrote, so a name in both
    // halves is possible and the live half wins.
    let live: HashSet<&str> = metadata
        .metadata_log()
        .iter()
        .map(|entry| entry.metadata_file.as_str())
        .chain(table.metadata_location())
        .collect();
    let paths = expired
        .iter()
        .map(|entry| entry.metadata_file.clone())
        .filter(|path| !live.contains(path.as_str()));
    delete_confined(table, metadata.location(), paths).await;
}

/// Names the write-path properties this table declares outside its own location.
///
/// They are not honoured (see the module docs), so the files under them survive
/// the purge. Said once, at the moment it becomes true, because "the purge left
/// data behind" and "this table writes its data somewhere else" are the same
/// fact and an operator reading only the first cannot get to the second.
fn warn_about_write_paths(table: &Table) {
    let metadata = table.metadata();
    let location = metadata.location();

    for property in WRITE_PATH_PROPERTIES {
        if let Some(declared) = metadata.properties().get(property)
            && !crate::location::is_within(location, declared)
        {
            tracing::warn!(
                table = %table.identifier(),
                property,
                declared,
                location,
                "This table writes files outside its own location, and a purge \
                 deletes only what is under that location. The files under the \
                 declared path are not removed — a catalog cannot tell that \
                 prefix apart from another table's."
            );
        }
    }
}

/// Deletes each path that is inside `root`, returning how many were not.
async fn delete_confined(
    table: &Table,
    root: &str,
    paths: impl IntoIterator<Item = String>,
) -> usize {
    let (owned, skipped): (Vec<String>, Vec<String>) = paths
        .into_iter()
        .partition(|path| crate::location::is_within(root, path));

    for path in &skipped {
        tracing::warn!(
            table = %table.identifier(),
            path,
            "Not deleting a file this table references but does not own"
        );
    }

    // Deleted one at a time rather than through `delete_stream`, and the reason
    // is that the two resolve a path differently.
    //
    // A location reaches the storage layer as `file:///C:/wh/…`, and the layer
    // strips `file:/` — one slash — leaving `//C:/wh/…`. `Operator::write`
    // normalises that against the operator's root, so the file lands where it
    // should. The batched deleter hands the path straight to the backend with no
    // normalisation, so it addresses something else — and deleting a path that
    // does not exist is documented as *not* an error, so the purge reports
    // success and the files survive.
    //
    // On Linux `//wh/x` and `/wh/x` are the same file, which is why only Windows
    // shows it. The rule is that the call which removes a file resolves its path
    // exactly as the call that wrote it, on every platform.
    //
    // The cost is a request per file where an object store could take a
    // thousand keys at once. Bounded concurrency covers most of it, and a purge
    // is a rare operation; the batched form is worth revisiting when it
    // normalises paths.
    //
    // Per-file also makes the failure reportable, and one error does not abandon
    // the rest: the table is already dropped, so nothing would revisit the files.
    let failed = stream::iter(owned)
        .map(|path| async move {
            match table.file_io().delete(&path).await {
                Ok(()) => None,
                Err(e) => {
                    tracing::warn!(
                        table = %table.identifier(),
                        %path,
                        error = %e,
                        "Could not delete a file this table owns; it is left as an orphan"
                    );
                    Some(())
                }
            }
        })
        .buffer_unordered(DELETE_CONCURRENCY)
        .filter_map(|outcome| async move { outcome })
        .count()
        .await;

    if failed > 0 {
        tracing::warn!(
            table = %table.identifier(),
            failed,
            "Some of this table's own files could not be deleted"
        );
    }

    skipped.len()
}

/// Every data-file path the manifests name, and how many manifests could not be
/// read.
///
/// Read here rather than streamed straight into the delete, because the
/// containment filter has to see each path before anything is removed.
///
/// Infallible by design. One unreadable manifest means the data files *it* names
/// are not enumerated; it does not mean the other manifests' files should be
/// kept, and it must not fail a drop that has already happened — see the module
/// docs.
async fn read_data_file_paths(table: &Table, manifests: &HashSet<String>) -> (Vec<String>, usize) {
    let io = table.file_io();

    let per_manifest: Vec<std::result::Result<Vec<String>, (String, Error)>> =
        stream::iter(manifests.iter().cloned())
            .map(|path| async move {
                let read = async {
                    let bytes = io.new_input(&path)?.read().await?;
                    let manifest = iceberg::spec::Manifest::parse_avro(&bytes)?;
                    Ok::<_, Error>(
                        manifest
                            .entries()
                            .iter()
                            .map(|entry| entry.data_file().file_path().to_string())
                            .collect::<Vec<String>>(),
                    )
                };
                read.await.map_err(|e| (path, e))
            })
            .buffer_unordered(MANIFEST_READ_CONCURRENCY)
            .collect()
            .await;

    let mut paths = Vec::new();
    let mut unreadable = 0usize;
    for outcome in per_manifest {
        match outcome {
            Ok(files) => paths.extend(files),
            Err((path, e)) => {
                unreadable += 1;
                tracing::warn!(
                    table = %table.identifier(),
                    manifest = %path,
                    error = %e,
                    "Could not read a manifest while purging; the data files it names are \
                     left in place"
                );
            }
        }
    }

    (paths, unreadable)
}

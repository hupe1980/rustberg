//! Containment checks for storage locations.
//!
//! # Why this exists
//!
//! Several requests let a client name a storage location: `createTable` accepts
//! a `location`, `createView` the same, and `registerTable` names a metadata
//! file outright. Every one of those locations later becomes the prefix of a
//! **vended storage credential**.
//!
//! That makes an unchecked location a confused-deputy hole. A caller permitted
//! to create a table in its own namespace could register one whose metadata
//! lives under somebody else's prefix:
//!
//! ```text
//! POST /v1/namespaces/mine/register
//! { "name": "borrowed", "metadata-location": "s3://someone-else/secrets/…json" }
//! ```
//!
//! and then ask for credentials on it. The catalog's own role reaches that
//! prefix, so the credential it mints does too. So a client-supplied location is
//! confined to the warehouse, before it is ever recorded.
//!
//! # Why `starts_with` is not the check
//!
//! The obvious implementation is a prefix test, and it is wrong at the segment
//! boundary:
//!
//! ```text
//! "s3://bucket/wh-evil/t".starts_with("s3://bucket/wh")  // true — different prefix!
//! ```
//!
//! A warehouse written without a trailing slash — the way every operator writes
//! it — therefore admits every sibling prefix that merely shares its spelling.
//! [`is_within`] compares whole segments, so `wh-evil` is not inside `wh`.
//!
//! # Scheme aliases
//!
//! `s3a://bucket/wh` and `s3://bucket/wh` are the same bucket, so a check that
//! treated them as different locations would reject legitimate Hadoop-style
//! paths — and, worse, invite an operator to widen the warehouse until they
//! passed. Aliases of one store are folded onto a canonical scheme, so the
//! comparison is about *where the bytes live* rather than how the URL was
//! spelled.

use iceberg::{TableUpdate, ViewUpdate};

use crate::error::{AppError, Result};

/// Folds the aliases of one storage service onto a single scheme.
///
/// Only aliases of the *same* service are folded. Two schemes that resolve to
/// different stores must never collapse together, or containment would be
/// decided across a boundary that really exists.
fn canonical_scheme(scheme: &str) -> &str {
    match scheme {
        // Hadoop's S3 connectors, all the same bucket namespace.
        "s3" | "s3a" | "s3n" => "s3",
        // Google Cloud Storage, spelled either way.
        "gs" | "gcs" => "gs",
        // ADLS Gen2; the `s` is TLS on the wire, not a different filesystem.
        "abfs" | "abfss" | "az" | "adls" => "abfs",
        other => other,
    }
}

/// Splits a location into its canonical scheme and its path.
///
/// A bare path with no scheme is local, and is reported as `file` so that
/// `/srv/warehouse` and `file:///srv/warehouse` compare equal — operators write
/// both, and they mean the same directory.
///
/// The leading slash is kept in the returned path, and [`is_within`] compares
/// it, because [`segments`] throws that distinction away: without it the
/// *relative* path `srv/warehouse/x` splits into the same segments as the
/// absolute `/srv/warehouse/x` and would be admitted into a warehouse it does
/// not name. A relative table location has no meaning here anyway — it would be
/// resolved against whatever directory the process happened to start in.
///
/// # Why `://` is not the only spelling
///
/// A URI has an authority only when it is written `scheme://authority/path`;
/// `file:///srv/wh` is that form with an *empty* authority, and `file:/srv/wh`
/// is the same location written without one. RFC 3986 says they resolve alike,
/// and Hadoop's `Path` normalises to the second — so a Spark writer commits
/// `file:/srv/wh/db/t/metadata/snap-….avro` for a table this catalog recorded as
/// `file:///srv/wh/db/t`.
///
/// Reading only `://` makes that fall through to the bare-path arm, where the
/// scheme becomes part of the *path*: the location splits into segments
/// `["file:", "srv", …]` and is refused as outside the table's own storage —
/// the table it was written by. So an authority-less scheme is recognised too,
/// and both spellings name one location.
fn split(location: &str) -> (String, &str) {
    if let Some((scheme, rest)) = location.split_once("://") {
        return (
            canonical_scheme(&scheme.to_ascii_lowercase()).to_string(),
            rest,
        );
    }

    // `scheme:/path` — the authority-less form. The remainder must be rooted:
    // `file:relative` names nothing this catalog can confine, and refusing it
    // here keeps it in the bare-path arm rather than inventing a root for it.
    if let Some((scheme, rest)) = location.split_once(':')
        && is_scheme(scheme)
        && rest.starts_with('/')
    {
        return (
            canonical_scheme(&scheme.to_ascii_lowercase()).to_string(),
            rest,
        );
    }

    ("file".to_string(), location)
}

/// Whether `candidate` is a URI scheme rather than the first part of a path.
///
/// RFC 3986 spells a scheme `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, and
/// one letter is excluded on top of that: `C:/wh` is a Windows drive, not a
/// scheme, and reading it as one would split a local path into a store called
/// `c` that no backend serves.
fn is_scheme(candidate: &str) -> bool {
    let mut chars = candidate.chars();
    candidate.len() > 1
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Whether a local path is rooted.
///
/// Only asked about the `file` scheme: after `scheme://` the remainder always
/// starts at an authority or a bucket, so there is no leading slash to compare.
fn is_absolute(path: &str) -> bool {
    path.starts_with('/')
}

/// Splits a path into segments, preserving the ones that mean something.
///
/// # An empty segment is a real segment in an object store
///
/// A doubled slash reads as a typo and is not one. S3 keys are opaque byte
/// strings: `wh/db/t/x` and `/wh/db/t/x` are two different objects, and neither
/// is inside the other. So `bucket//wh` is **not** `bucket/wh`, and folding the
/// two together is what let a signed request address a key outside the table it
/// was authorized for — the checked string and the signed string stopped being
/// one string, which is the whole contract
/// [`sign::Addressed`](crate::catalog::v1::sign) rests on.
///
/// This is the same argument that already keeps `.`: on a filesystem it means
/// "this directory" and could be dropped, but in an object store it is an
/// ordinary key segment and `wh/./t` and `wh/t` are two different objects. The
/// comparison here has to be about the bytes the storage service will address.
/// `..` is refused outright by the callers below rather than resolved, for the
/// same reason.
///
/// # And a filesystem is the exception, because there it really is a typo
///
/// POSIX collapses interior `//`, so `/srv/wh//db` and `/srv/wh/db` are one
/// directory and refusing the first would be a false alarm. There is no signing
/// path for `file://`, so nothing downstream depends on the distinction. Empty
/// segments are therefore folded for `file` and preserved everywhere else —
/// scheme-dependent because the underlying storage semantics genuinely differ.
///
/// One leading empty segment is always dropped: it comes from the path's own
/// leading `/`, which [`split`] leaves on for `file` and for the authority-less
/// `s3:/bucket/wh` spelling, and it separates nothing.
fn segments<'a>(path: &'a str, scheme: &str) -> Vec<&'a str> {
    if scheme == "file" {
        return path.split('/').filter(|s| !s.is_empty()).collect();
    }
    let path = path.strip_prefix('/').unwrap_or(path);
    if path.is_empty() {
        return Vec::new();
    }
    path.split('/').collect()
}

/// Trims the trailing empty segments a root's own trailing slash produces.
///
/// `s3://bucket/wh` and `s3://bucket/wh/` name the same prefix — every operator
/// writes both — so a root is compared without them. A *candidate* keeps its
/// trailing empty, because for [`is_prefix_within`] a trailing slash is the
/// difference between a prefix confined to one table and one that also matches
/// its siblings.
fn root_segments<'a>(path: &'a str, scheme: &str) -> Vec<&'a str> {
    let mut segments = segments(path, scheme);
    while segments.last().is_some_and(|last| last.is_empty()) {
        segments.pop();
    }
    segments
}

/// True when `candidate` is `root` itself, or something nested inside it.
///
/// Comparison is segment-wise, so a sibling prefix that merely shares spelling
/// with the root — `wh-evil` against `wh` — is *not* inside it.
///
/// A `..` segment anywhere in `candidate` makes the answer `false`. Resolving it
/// would let a location climb back out of a root it appeared to be under, and no
/// legitimate caller needs one.
pub fn is_within(root: &str, candidate: &str) -> bool {
    depth_below(root, candidate).is_some()
}

/// True when `candidate` is strictly *inside* `root`, never equal to it.
///
/// For S3 list prefixes, which the service matches as raw strings: a prefix of
/// `wh/db/t` returns the keys of `wh/db/t2` as well, so a listing scoped to a
/// table has to name something below the table's location rather than the
/// location itself.
pub fn is_prefix_within(root: &str, candidate: &str) -> bool {
    // Deeper, or the same depth with a trailing slash — both name only what is
    // under the root. For a non-`file` scheme a trailing slash *is* a segment
    // and so already counts as deeper; the explicit check is for `file`, where
    // empty segments are folded.
    depth_below(root, candidate).is_some_and(|depth| depth > 0 || candidate.ends_with('/'))
}

/// How many segments `candidate` lies below `root`, or `None` when it is not
/// inside it.
fn depth_below(root: &str, candidate: &str) -> Option<usize> {
    let (root_scheme, root_path) = split(root);
    let (candidate_scheme, candidate_path) = split(candidate);

    if root_scheme != candidate_scheme {
        return None;
    }

    // A local path must be rooted the same way as the warehouse, or two
    // different directories compare equal — see `split`.
    if root_scheme == "file" && is_absolute(root_path) != is_absolute(candidate_path) {
        return None;
    }

    let root = root_segments(root_path, &root_scheme);
    let candidate = segments(candidate_path, &candidate_scheme);

    // Refused however deep it appears: resolving it could climb out of the root.
    if candidate.contains(&"..") {
        return None;
    }
    candidate
        .starts_with(&root)
        .then(|| candidate.len() - root.len())
}

/// The bucket and key an S3 location names, under any alias of the scheme, or
/// `None` for another store or an empty bucket.
///
/// The one splitter, so that what may be vended for, what may be signed for and
/// what containment compares all agree on which locations are S3.
pub fn split_s3(location: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = split(location);
    // `s3:/bucket/key` has a slash before its bucket; `s3:///key` has no bucket.
    let rest = match rest.strip_prefix('/') {
        Some(rooted) if !location.contains("://") => rooted,
        _ => rest,
    };
    let (bucket, key) = rest.split_once('/').unwrap_or((rest, ""));
    (scheme == "s3" && !bucket.is_empty()).then_some((bucket, key))
}

/// The local path a `file://` location names.
///
/// # Why this is not `strip_prefix("file://")`
///
/// On Unix it is: `file:///var/lib/rustberg` strips to `/var/lib/rustberg` and
/// that is the path. On Windows the same URL is written `file:///C:/data`, and
/// stripping leaves `/C:/data` — which is not a Windows path. It has a root but
/// no drive prefix, so `Path::is_absolute` is false and joining it onto the
/// current directory yields `C:\…\C:\data`, a colon where none may be. The
/// operating system answers `ERROR_INVALID_NAME`, and the failure surfaces
/// wherever the path is first used rather than where it was built.
///
/// So a leading slash is dropped when a drive letter follows it. Both callers
/// that turn a configured URL into a path go through here — the warehouse the
/// registry creates, and the catalog file the server opens — because two copies
/// of this would be one edit away from disagreeing about where a deployment
/// keeps its data.
///
/// Windows is not a released or CI-tested platform — the container is the answer
/// there — so the drive-letter half is kept correct rather than claimed: the
/// rule takes the platform as an argument and both behaviours are unit-tested
/// from any host, so a local Windows build is not quietly broken.
///
/// Nothing is percent-decoded. These URLs are written by an operator or by this
/// crate's own default-warehouse helper, neither of which encodes, and decoding
/// would change the meaning of a path that legitimately contains `%`.
#[must_use]
pub fn path_from_url(location: &str) -> &str {
    without_url_prefix(location, cfg!(windows))
}

/// The `file://` URL naming a local path — the inverse of [`path_from_url`].
///
/// # Why this is not `format!("file://{path}")`
///
/// On Unix it is: `/var/lib/rustberg` interpolates to `file:///var/lib/rustberg`,
/// three slashes and all. On Windows the same formatting yields
/// `file://C:\data\warehouse`, which is not a URL anyone can resolve — the
/// drive letter lands where the *authority* goes, and the separators are the
/// wrong ones. What comes back out of an object-store layer given that is
/// `/C:\data\warehouse`, a leading slash before a drive and mixed separators,
/// and the operating system answers `ERROR_INVALID_NAME` at the first read or
/// delete rather than where the URL was built.
///
/// So separators are normalised and a drive letter gets the third slash that
/// makes it a path rather than a host. Every place that turns a path into a
/// location goes through here — the warehouse a registry canonicalises, the
/// default warehouse for a server started without one — because a URL built one
/// way and read back another is a deployment that writes where nothing looks.
#[must_use]
pub fn url_from_path(path: impl AsRef<std::path::Path>) -> String {
    to_url(&path.as_ref().display().to_string(), cfg!(windows))
}

/// The rule [`url_from_path`] applies, with the platform as an argument so both
/// halves are testable from either.
fn to_url(path: &str, windows: bool) -> String {
    // Only on Windows: a backslash is an ordinary character in a Unix filename,
    // and rewriting it there would rename the file being addressed.
    let normalized = if windows {
        path.replace('\\', "/")
    } else {
        path.to_string()
    };

    if windows && starts_with_drive_letter(&normalized) {
        format!("file:///{normalized}")
    } else {
        format!("file://{normalized}")
    }
}

/// The rule [`path_from_url`] applies, with the platform as an argument so both
/// halves are testable from either.
fn without_url_prefix(location: &str, windows: bool) -> &str {
    // Both spellings of a local URL, for the reason given on `split`: an
    // authority is optional, so Hadoop writes `file:/srv/wh` for what an
    // operator writes `file:///srv/wh`. Stripping only the first leaves the
    // scheme glued to the path, which is then relative and gets resolved
    // against whatever directory the process started in.
    let rest = location
        .strip_prefix("file://")
        .or_else(|| {
            location
                .strip_prefix("file:")
                .filter(|rest| rest.starts_with('/'))
        })
        .unwrap_or(location);

    if windows
        && let Some(after) = rest.strip_prefix('/')
        && starts_with_drive_letter(after)
    {
        return after;
    }

    rest
}

/// Whether `path` opens with a Windows drive specification — `C:`, `C:/`, `C:\`.
///
/// Checked rather than assumed, so `/etc/…` on a Unix path is left alone and a
/// directory genuinely named `C:` is only mishandled on the platform where it
/// cannot exist.
fn starts_with_drive_letter(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Whether a credential provider may vend for `location`.
///
/// # An empty list grants nothing
///
/// The scope a provider will sign for is exactly the prefixes it was given, and
/// "none configured" means none — never "anywhere". Reading it the other way
/// makes a provider built without prefixes mint credentials for any bucket its
/// role can reach, which is the confused-deputy hole
/// [`LocationBound`] exists to close, one layer down.
///
/// Failing closed costs a misconfigured deployment its credential vending,
/// which is visible and recoverable. Failing open costs it the blast radius of
/// the server's own storage role, silently.
pub fn is_vendable(allowed_prefixes: &[String], location: &str) -> bool {
    allowed_prefixes
        .iter()
        .any(|prefix| is_within(prefix, location))
}

/// How far a client may move a resource's storage.
///
/// # Why this is a choice at all, and why the default is the tight one
///
/// Every guarantee in this crate is written over the **namespace tree**: a Cedar
/// policy names `Namespace::"acme␟finance"`, and a caller either may reach what
/// is under it or may not. Storage access is written over a **path**: a vended
/// credential, and a signature, are scoped to the location the table declares.
///
/// Those two hierarchies are only the same hierarchy while a table's files stay
/// where its name puts them. Let a table declare any location in the warehouse
/// and the mapping breaks in one move: a caller with `Update` on one table of
/// its own points that table at `…/finance/secret`, asks for credentials, and is
/// handed a correctly-scoped credential for a prefix its policy never mentioned.
/// Nothing in that sequence is a bug in the authorizer — every step is
/// permitted. The location was simply not something the caller should have been
/// able to choose.
///
/// Apache Polaris draws the same line, from the same reasoning, and defaults the
/// same way (`ALLOW_UNSTRUCTURED_TABLE_LOCATION`, off).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocationScope {
    /// A resource's files live under `<warehouse>/<namespace…>/<name>` — the
    /// layout the registries already assign, held to as a *rule*.
    ///
    /// The storage hierarchy is then the policy hierarchy, so a location-scoped
    /// credential is a faithful enforcement of a namespace-scoped grant. Names
    /// alone do not keep two resources apart — a table and a namespace may share
    /// one, and a rename leaves files behind — so the registries also refuse a
    /// location that overlaps another's.
    #[default]
    Table,
    /// Anywhere inside the warehouse.
    ///
    /// What it is for: adopting a lake whose layout predates this catalog, where
    /// `registerTable` has to name files that are not where a name would put
    /// them.
    ///
    /// What it costs: the paragraph above, in full. A caller permitted to write
    /// **one** table can point it anywhere in the warehouse and be credentialed
    /// there. Only choose it where something outside Rustberg enforces the
    /// isolation — a bucket per tenant, say — or where every principal that can
    /// write is trusted with the whole warehouse.
    Warehouse,
}

impl LocationScope {
    /// Parses the configured value.
    ///
    /// # Errors
    ///
    /// [`AppError::Internal`] naming the accepted values. Unrecognised is a
    /// startup failure rather than a silent fall back to either side: falling
    /// back to `Table` breaks a deployment that meant `Warehouse`, and falling
    /// back to `Warehouse` silently removes the bound.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "table" => Ok(Self::Table),
            "warehouse" => Ok(Self::Warehouse),
            other => Err(AppError::Internal(format!(
                "Unknown storage.location_scope '{other}'. Valid values are 'table' (the \
                 default: a resource's files live under <warehouse>/<namespace>/<name>) \
                 and 'warehouse' (anywhere in the warehouse, which lets a caller \
                 permitted to write one table be credentialed for any prefix in it)."
            ))),
        }
    }
}

/// The prefix a resource's storage must sit inside, and enough context to say
/// why when it does not.
///
/// One value built once per request, then asked about every location that
/// request carries — a `createTable` body, the four a `commitTable` carries, the
/// location a registered metadata file declares. Building it once is what keeps
/// those callers from each deciding the rule for themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationBound {
    root: String,
    scope: LocationScope,
}

impl LocationBound {
    /// The bound for one named resource, given the prefix its namespace occupies.
    ///
    /// `namespace_prefix` is where the backend holding this namespace keeps its
    /// resources — `warehouse` plus the namespace's own levels, *as that backend
    /// sees them*. It is passed in rather than derived here because under
    /// federation the two differ: a mount's name is a segment of the namespace
    /// **here** and not a segment of the path **there**, so building the prefix
    /// from the federated namespace produces `…/prod/db/events` for a table the
    /// mount itself keeps at `…/db/events`, and every register into a mount
    /// fails its own bound. [`CatalogStore::namespace_prefix_for`] is what
    /// routes it.
    ///
    /// Under [`LocationScope::Warehouse`] neither the prefix nor the name is
    /// used — the bound is the warehouse — and both are taken anyway so a caller
    /// cannot express "confine this, but I have not worked out to what".
    ///
    /// [`CatalogStore::namespace_prefix_for`]: crate::catalog::CatalogStore::namespace_prefix_for
    pub fn new(scope: LocationScope, warehouse: &str, namespace_prefix: &str, name: &str) -> Self {
        let root = match scope {
            LocationScope::Warehouse => warehouse.to_string(),
            LocationScope::Table => {
                format!("{}/{}", namespace_prefix.trim_end_matches('/'), name)
            }
        };
        Self { root, scope }
    }

    /// The prefix itself, for a caller that needs to build a default location
    /// rather than check one.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Confines one client-supplied location.
    ///
    /// # Errors
    ///
    /// [`AppError::BadRequest`] when `location` is empty or falls outside the
    /// bound. The message names the bound, because the caller is permitted to
    /// know where it *may* write — it is the location it did not get access to
    /// that stays unnamed.
    pub fn ensure(&self, location: &str) -> Result<()> {
        if location.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Storage location must not be empty".to_string(),
            ));
        }

        if is_within(&self.root, location) {
            return Ok(());
        }

        Err(AppError::BadRequest(self.explain(location)))
    }

    /// The same, as an [`iceberg::Error`], for a caller inside a
    /// [`CatalogStore`](crate::catalog::CatalogStore) — which speaks that
    /// vocabulary. Maps to `400`.
    ///
    /// # Errors
    ///
    /// [`iceberg::ErrorKind::DataInvalid`] when `location` falls outside.
    pub fn ensure_iceberg(&self, location: &str) -> iceberg::Result<()> {
        if is_within(&self.root, location) {
            return Ok(());
        }
        Err(iceberg::Error::new(
            iceberg::ErrorKind::DataInvalid,
            self.explain(location),
        ))
    }

    /// The same, for a table that a commit creates.
    ///
    /// Also accepts the location this catalog itself chooses while the ordinary
    /// one is in use: that path, a dash and a UUID. The commit sends back what
    /// `stage-create` answered, and nothing remembers the answer.
    ///
    /// # Errors
    ///
    /// [`iceberg::ErrorKind::DataInvalid`] when `location` falls outside.
    pub fn ensure_created(&self, location: &str) -> iceberg::Result<()> {
        let chosen_here = location
            .trim_end_matches('/')
            .strip_prefix(&self.root)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|id| id.len() == 36 && uuid::Uuid::try_parse(id).is_ok());
        if chosen_here {
            return Ok(());
        }
        self.ensure_iceberg(location)
    }

    /// Confines every location a **table commit** carries, given where the
    /// table's files are *now*.
    ///
    /// # Why a commit carries any, and why two bounds
    ///
    /// `createTable` and `registerTable` obviously name a location. `commitTable`
    /// reads as "change the schema, add a snapshot" and names four:
    ///
    /// | Update | Names | Bounded by |
    /// |---|---|---|
    /// | `SetLocation` | the table's location — it *moves* the table | `self`, or `current` |
    /// | `AddSnapshot` | a manifest list, read by a plan and deleted by a purge | `current` |
    /// | `SetStatistics`, `SetPartitionStatistics` | a Puffin file, deleted by a purge | `current` |
    ///
    /// The three that name *files* are bounded by the table's own location:
    /// whatever it is, the table already owns it and a credential is already
    /// scoped to exactly that, so a file underneath grants nothing new. It has to
    /// be the location and not the name, because **rename** moves a registry
    /// entry and never the files — `db.old` renamed to `db.new` keeps its files
    /// at `…/db/old`, and a bound taken from the new name would make the table
    /// unwritable.
    ///
    /// `SetLocation` *changes* what a credential will be scoped to, so it is
    /// bounded by what the caller's name entitles it to. Anything under `current`
    /// passes too: that is reorganising where the table already is.
    ///
    /// What it cannot reach is the *contents* of a manifest, which lists data
    /// files by path; [`catalog::purge`](crate::catalog::purge) takes that end
    /// instead.
    ///
    /// # Errors
    ///
    /// [`iceberg::ErrorKind::DataInvalid`] naming the first location that falls
    /// outside, which maps to `400`. An [`iceberg::Error`] rather than an
    /// [`AppError`] because this runs inside a
    /// [`CatalogStore`](crate::catalog::CatalogStore) — the one place `current`
    /// is in hand without loading the table twice.
    pub fn ensure_commit(&self, current: &str, updates: &[TableUpdate]) -> iceberg::Result<()> {
        for update in updates {
            // Matched by variant rather than by scanning the serialised form for
            // anything path-shaped: a heuristic over JSON both misses a path
            // under an unexpected key and refuses a property value that merely
            // looks like one.
            //
            // The `_` arm is the risk, and it is bounded by
            // `commit_cannot_move_a_table_outside_its_bound`, which sends the
            // wire form of all four actions. Reviewed against `iceberg` 0.10; a
            // dependency bump that adds a location-carrying update needs a line
            // here.
            match update {
                TableUpdate::SetLocation { location } => {
                    if !is_within(&self.root, location) && !is_within(current, location) {
                        return Err(iceberg::Error::new(
                            iceberg::ErrorKind::DataInvalid,
                            self.explain(location),
                        ));
                    }
                }
                TableUpdate::AddSnapshot { snapshot } => {
                    Self::ensure_owned(current, snapshot.manifest_list())?;
                }
                TableUpdate::SetStatistics { statistics } => {
                    Self::ensure_owned(current, &statistics.statistics_path)?;
                }
                TableUpdate::SetPartitionStatistics {
                    partition_statistics,
                } => {
                    Self::ensure_owned(current, &partition_statistics.statistics_path)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The same rule for a **view commit**.
    ///
    /// A view has no snapshots and no statistics, so `SetLocation` is the only
    /// update that carries a path — but it carries it for the same reason and
    /// gets the same answer.
    ///
    /// # Errors
    ///
    /// [`iceberg::ErrorKind::DataInvalid`] naming the location that falls
    /// outside.
    pub fn ensure_view_commit(&self, current: &str, updates: &[ViewUpdate]) -> iceberg::Result<()> {
        for update in updates {
            if let ViewUpdate::SetLocation { location } = update
                && !is_within(&self.root, location)
                && !is_within(current, location)
            {
                return Err(iceberg::Error::new(
                    iceberg::ErrorKind::DataInvalid,
                    self.explain(location),
                ));
            }
        }
        Ok(())
    }

    /// The same rule again, for a view commit that arrives as **finished
    /// metadata** rather than as a list of updates.
    ///
    /// The HTTP handler applies the client's `ViewUpdate`s itself, so it can
    /// check each one; an in-process host holds a `ViewMetadata` and edits it,
    /// so what reaches this check is only the result. The question is the same —
    /// may this view live where it now says it does — and it must be asked, or
    /// the library surface would be the one way to move a view's storage outside
    /// the prefix its name puts it in.
    ///
    /// `current` is allowed for the reason a rename is: a view's files do not
    /// move when its registry entry does, so a document that already sits where
    /// the catalog put it stays legal.
    ///
    /// # Errors
    ///
    /// [`iceberg::ErrorKind::DataInvalid`] naming the location that falls
    /// outside.
    pub fn ensure_view_commit_metadata(
        &self,
        current: &str,
        metadata: &iceberg::spec::ViewMetadata,
    ) -> iceberg::Result<()> {
        let location = metadata.location();
        if is_within(&self.root, location) || is_within(current, location) {
            return Ok(());
        }
        Err(iceberg::Error::new(
            iceberg::ErrorKind::DataInvalid,
            self.explain(location),
        ))
    }

    /// Refuses a file the table does not own.
    fn ensure_owned(current: &str, location: &str) -> iceberg::Result<()> {
        if is_within(current, location) {
            return Ok(());
        }
        Err(iceberg::Error::new(
            iceberg::ErrorKind::DataInvalid,
            format!(
                "This commit names the file '{location}', which is outside the table's own \
                 storage ('{current}'). A commit records files the table owns; one it does \
                 not own would be read by a scan plan and deleted by a purge, neither of \
                 which this table is entitled to do to it."
            ),
        ))
    }

    /// Why a location was refused, in terms of the scope that refused it.
    ///
    /// The two scopes fail for different reasons and an operator reading the
    /// message has different work to do, so they do not share a sentence.
    fn explain(&self, location: &str) -> String {
        match self.scope {
            LocationScope::Table => format!(
                "Storage location '{location}' is outside '{}', which is where this \
                 catalog keeps this resource's files. A location-scoped credential is \
                 how a namespace-scoped grant is enforced, so a resource may not \
                 declare storage outside the prefix its name puts it in. Set \
                 `storage.location_scope = \"warehouse\"` to adopt a layout that \
                 predates this catalog — and read what that costs before you do.",
                self.root
            ),
            LocationScope::Warehouse => format!(
                "Storage location '{location}' is outside this catalog's warehouse \
                 ('{}'). A catalog only manages locations within its own warehouse, \
                 because the credentials it vends are scoped to them.",
                self.root
            ),
        }
    }
}

/// `location` as a sortable key: canonical scheme, canonical segments, and a
/// trailing slash, so everything inside a location starts with its key and a
/// sibling that merely shares spelling does not.
pub(crate) fn claim_key(location: &str) -> String {
    let (scheme, path) = split(location);
    let segments = root_segments(path, &scheme);
    let mut key = format!("{scheme}://");
    for segment in segments {
        key.push_str(segment);
        key.push('/');
    }
    key
}

/// Exclusive end of the keys inside `key`, itself included: `0` is the byte
/// after `/`.
pub(crate) fn claim_end(key: &str) -> String {
    format!("{}0", key.trim_end_matches('/'))
}

/// The keys of every location that contains `key`, without `key` itself.
pub(crate) fn claim_ancestors(key: &str) -> Vec<String> {
    let start = key.find("://").map_or(0, |at| at + 3);
    key[start..]
        .match_indices('/')
        .map(|(at, _)| key[..start + at + 1].to_string())
        .filter(|ancestor| ancestor.len() < key.len())
        .collect()
}

/// `<warehouse>/<namespace…>/<name>`: where the registries put a resource's
/// files, restated so a client-supplied location can be held to it.
///
/// Kept here rather than in each backend because it is the same rule read from
/// two sides — the side that *assigns* a location and the side that *checks*
/// one — and a copy is one edit away from the two disagreeing, silently and in
/// the direction that grants more.
pub fn canonical_prefix(warehouse: &str, namespace: &[String], name: &str) -> String {
    let mut prefix = join_segments(warehouse, namespace);
    prefix.push('/');
    prefix.push_str(name);
    prefix
}

/// `<warehouse>/<namespace…>`, with no trailing slash.
///
/// The prefix a backend keeps one namespace's resources under. Public because
/// every [`CatalogStore`](crate::catalog::CatalogStore) answers
/// `namespace_prefix_for` with it, and a per-backend copy is one edit away from
/// two backends laying out the same namespace differently.
pub fn namespace_prefix(warehouse: &str, namespace: &[String]) -> String {
    join_segments(warehouse, namespace)
}

/// One spelling for a warehouse: a bare local path becomes its absolute
/// `file://` URL, and anything with a scheme is left as written.
///
/// The registry lays tables out under the URL; the server must advertise the
/// same string and recognise a client naming it either way, or a client that
/// spells the warehouse the way its tables are spelled is refused as asking for
/// an unknown one. Apache's REST Compatibility Kit found exactly that.
#[must_use]
pub fn canonical_warehouse(location: &str) -> String {
    if location.contains("://") && !location.starts_with("file://") {
        return location.to_string();
    }
    let path = path_from_url(location);
    let absolute = if std::path::Path::new(path).is_absolute() {
        std::path::PathBuf::from(path)
    } else {
        std::env::current_dir()
            .map(|dir| dir.join(path))
            .unwrap_or_else(|_| std::path::PathBuf::from(path))
    };
    url_from_path(absolute)
}

/// `<warehouse>/<namespace…>/<name>`: where a table is created when its
/// creator names no location.
///
/// Shared by both backends for the reason [`namespace_prefix`] is: each used to
/// format it itself, and both wrote `s3://warehouse//db/t` for a warehouse
/// configured with a trailing slash — an empty segment, which is significant in
/// an object key and which readers refuse.
pub fn table_location(warehouse: &str, namespace: &[String], name: &str) -> String {
    format!("{}/{name}", join_segments(warehouse, namespace))
}

/// `<warehouse>/<namespace…>`, with no trailing slash.
fn join_segments(warehouse: &str, namespace: &[String]) -> String {
    let mut out = warehouse.trim_end_matches('/').to_string();
    for level in namespace {
        out.push('/');
        out.push_str(level);
    }
    out
}

#[cfg(test)]
mod tests {

    /// A trailing slash on the warehouse is notational; the table's location
    /// has no empty segment either way.
    #[test]
    fn a_table_location_has_no_empty_segment() {
        let ns = ["db".to_string()];
        assert_eq!(table_location("s3://wh/", &ns, "t"), "s3://wh/db/t");
        assert_eq!(table_location("s3://wh", &ns, "t"), "s3://wh/db/t");
    }
    use super::*;

    /// A `file://` URL becomes a usable path on both platforms.
    ///
    /// The Windows half is where this earns its keep: `file:///C:/data` strips
    /// to `/C:/data`, which has a root but no drive prefix, so `is_absolute` is
    /// false and joining it onto the current directory produces a path with a
    /// colon where none may be. The operating system answers
    /// `ERROR_INVALID_NAME` somewhere far from where the path was built.
    #[test]
    fn a_file_url_becomes_a_path_on_either_platform() {
        // Unix, and Windows written the way a URL writes it.
        assert_eq!(
            without_url_prefix("file:///var/lib/rustberg", false),
            "/var/lib/rustberg"
        );
        assert_eq!(without_url_prefix("file:///C:/data", true), "C:/data");
        assert_eq!(without_url_prefix("file:///C:\\data", true), "C:\\data");
        assert_eq!(without_url_prefix("file:///C:", true), "C:");

        // Two slashes, no third: already a path.
        assert_eq!(without_url_prefix("file://C:/data", true), "C:/data");

        // One slash: the authority-less spelling Hadoop writes. Without this
        // the scheme stays glued on, the path is relative, and a warehouse
        // configured that way is created under the process's own directory.
        assert_eq!(
            without_url_prefix("file:/var/lib/rustberg", false),
            "/var/lib/rustberg"
        );
        assert_eq!(without_url_prefix("file:/C:/data", true), "C:/data");

        // Not rooted, so not a path this catalog will invent a root for.
        assert_eq!(without_url_prefix("file:relative", false), "file:relative");

        // No scheme at all passes through.
        assert_eq!(
            without_url_prefix("/var/lib/rustberg", false),
            "/var/lib/rustberg"
        );
        assert_eq!(without_url_prefix("C:/data", true), "C:/data");
    }

    /// Nothing outside this module spells the `file://` rule by hand.
    ///
    /// Both directions look like one line of string handling and are not, and
    /// the way that surfaces is a platform-specific failure a long way from the
    /// code that wrote it — a warehouse URL with a drive letter in the authority
    /// position, or a path with a leading slash before one. Every such spelling
    /// found so far was somebody reaching for the obvious `strip_prefix` or
    /// `format!`, in a place where the rule was not visible.
    ///
    /// So it is a gate rather than a convention. Literals are untouched: a fixed
    /// `"file:///tmp/x"` in a fixture names no real path and cannot be wrong.
    /// What is banned is *deriving* one from a path or a URL.
    #[test]
    fn the_file_url_rule_has_one_spelling() {
        const BANNED: &[(&str, &str)] = &[
            ("strip_prefix(\"file://\")", "location::path_from_url"),
            ("strip_prefix(\"file:\")", "location::path_from_url"),
            ("trim_start_matches(\"file://\")", "location::path_from_url"),
            ("format!(\"file://{}\"", "location::url_from_path"),
            ("format!(\"file:///{}\"", "location::url_from_path"),
        ];

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut offences = Vec::new();

        let mut pending = vec![root.join("src"), root.join("tests")];
        while let Some(dir) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                // This module is where the rule lives.
                if path == root.join("src").join("location.rs") {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                for (number, line) in text.lines().enumerate() {
                    let code = line.trim_start();
                    if code.starts_with("//") {
                        continue;
                    }
                    for (banned, instead) in BANNED {
                        if code.contains(banned) {
                            offences.push(format!(
                                "{}:{}: `{banned}` — use `{instead}`",
                                path.strip_prefix(root).unwrap_or(&path).display(),
                                number + 1
                            ));
                        }
                    }
                }
            }
        }

        assert!(
            offences.is_empty(),
            "a `file://` URL and a local path are not the same string on every \
             platform, and these spell the conversion by hand:\n  {}",
            offences.join("\n  ")
        );
    }

    /// A path becomes a URL and comes back unchanged, on either platform.
    ///
    /// The round trip is the property that matters: a warehouse is written as a
    /// URL, read back as a path, and joined with namespace segments in between.
    /// If the two halves disagree the files land somewhere nothing looks for
    /// them, and the first sign of it is a read or a delete failing far away.
    #[test]
    fn a_path_and_its_url_round_trip() {
        // (path, platform, its URL, the path that comes back)
        for (path, windows, url, back) in [
            (
                "/var/lib/rustberg",
                false,
                "file:///var/lib/rustberg",
                "/var/lib/rustberg",
            ),
            (
                "C:/data/warehouse",
                true,
                "file:///C:/data/warehouse",
                "C:/data/warehouse",
            ),
            (
                "C:\\data\\warehouse",
                true,
                "file:///C:/data/warehouse",
                "C:/data/warehouse",
            ),
            ("/tmp/wh", true, "file:///tmp/wh", "/tmp/wh"),
        ] {
            assert_eq!(to_url(path, windows), url, "{path} -> url");
            assert_eq!(
                without_url_prefix(&to_url(path, windows), windows),
                back,
                "{path} -> url -> path"
            );
        }

        // The shape that broke Windows: two slashes and native separators.
        assert_ne!(
            to_url("C:\\data\\warehouse", true),
            "file://C:\\data\\warehouse",
            "a drive letter must not land in the authority position"
        );
    }

    /// The drive-letter rule applies on Windows only, so a Unix path that
    /// happens to look like one is left alone.
    #[test]
    fn a_unix_path_is_never_read_as_a_drive() {
        assert_eq!(without_url_prefix("file:///C:/data", false), "/C:/data");
        assert_eq!(
            without_url_prefix("file:///etc/rustberg", true),
            "/etc/rustberg"
        );
        // A single letter and no colon is a directory, not a drive.
        assert_eq!(without_url_prefix("file:///c/data", true), "/c/data");
    }

    #[test]
    fn a_location_inside_the_warehouse_is_accepted() {
        assert!(is_within("s3://bucket/wh", "s3://bucket/wh/db/events"));
        assert!(is_within("s3://bucket/wh/", "s3://bucket/wh/db/events"));
        assert!(is_within("s3://bucket/wh", "s3://bucket/wh"));
    }

    /// A string prefix test says `wh-evil` is inside `wh`, so a warehouse
    /// written without a trailing slash would admit every sibling that shares
    /// its spelling.
    #[test]
    fn a_sibling_prefix_is_not_inside_the_warehouse() {
        assert!("s3://bucket/wh-evil/t".starts_with("s3://bucket/wh"));
        assert!(!is_within("s3://bucket/wh", "s3://bucket/wh-evil/t"));
        assert!(!is_within("s3://bucket/wh", "s3://bucket/whatever"));
    }

    #[test]
    fn another_bucket_is_never_inside() {
        assert!(!is_within("s3://bucket/wh", "s3://other-bucket/wh/t"));
    }

    #[test]
    fn a_shallower_location_is_not_inside() {
        assert!(!is_within("s3://bucket/wh/deep", "s3://bucket/wh"));
    }

    /// Hadoop-style S3 URLs name the same bucket, so they must compare equal —
    /// otherwise an operator widens the warehouse until they pass.
    #[test]
    fn scheme_aliases_of_one_store_agree() {
        assert!(is_within("s3://bucket/wh", "s3a://bucket/wh/t"));
        assert!(is_within("s3a://bucket/wh", "s3://bucket/wh/t"));
        assert!(is_within("gs://bucket/wh", "gcs://bucket/wh/t"));
        assert!(is_within("abfss://fs@acct/wh", "abfs://fs@acct/wh/t"));
    }

    #[test]
    fn different_stores_never_agree() {
        assert!(!is_within("s3://bucket/wh", "gs://bucket/wh/t"));
        assert!(!is_within("s3://bucket/wh", "file:///bucket/wh/t"));
    }

    #[test]
    fn a_bare_path_is_a_local_path() {
        assert!(is_within("/srv/warehouse", "file:///srv/warehouse/db/t"));
        assert!(is_within("file:///srv/warehouse", "/srv/warehouse/db/t"));
        assert!(!is_within("/srv/warehouse", "/srv/warehouse-other/db/t"));
    }

    /// The authority-less spelling of a URL names the same location as the
    /// spelling with an empty authority.
    ///
    /// This is the shape a Spark commit arrives in: Hadoop's `Path` normalises
    /// `file:///tmp/wh/ns/t` to `file:/tmp/wh/ns/t`, so the manifest list an
    /// `AddSnapshot` carries is spelled with one slash while the table location
    /// the catalog recorded has three. Read as a bare path the first splits
    /// into segments `["file:", "tmp", …]` and the table is refused the files
    /// it just wrote — the first `INSERT` into a new table fails at commit.
    #[test]
    fn an_authority_less_url_names_the_same_location() {
        let table = "file:///tmp/rustberg-wh/ns/t";
        assert!(is_within(
            table,
            "file:/tmp/rustberg-wh/ns/t/metadata/snap-1.avro"
        ));
        assert!(is_within(
            "file:/tmp/rustberg-wh/ns/t",
            &format!("{table}/d/f")
        ));
        assert!(is_within("/tmp/rustberg-wh", "file:/tmp/rustberg-wh/ns/t"));

        // Object stores are written the same way by the same code paths.
        assert!(is_within("s3://bucket/wh", "s3:/bucket/wh/db/t"));
        assert!(is_within("s3a:/bucket/wh", "s3://bucket/wh/db/t"));
        assert!(is_prefix_within(
            "file:///tmp/wh/t",
            "file:/tmp/wh/t/data/f"
        ));

        // Recognising the scheme must not widen anything: a sibling prefix, a
        // different store and a traversal are refused in this spelling too.
        assert!(!is_within("file:///tmp/wh", "file:/tmp/wh-evil/t"));
        assert!(!is_within("s3://bucket/wh", "gs:/bucket/wh/t"));
        assert!(!is_within("file:///tmp/wh", "file:/tmp/wh/../etc/passwd"));

        // Still relative, so still outside an absolute warehouse.
        assert!(!is_within("file:///tmp/wh", "file:tmp/wh/t"));
    }

    /// A drive letter is not a scheme, and a colon in a directory name is not
    /// one either — both would otherwise be split off as a store of their own.
    #[test]
    fn a_colon_that_is_not_a_scheme_is_left_in_the_path() {
        assert_eq!(split("C:/data/wh"), ("file".to_string(), "C:/data/wh"));
        assert_eq!(
            split("/srv/wh/a:b/t"),
            ("file".to_string(), "/srv/wh/a:b/t")
        );
        assert!(is_within("C:/data/wh", "C:/data/wh/db/t"));
        assert!(!is_within("C:/data/wh", "D:/data/wh/db/t"));
    }

    /// Segment comparison drops the leading slash, so without an explicit test
    /// a *relative* path is admitted into an absolute warehouse — two different
    /// directories, decided equal.
    #[test]
    fn a_relative_path_is_not_inside_an_absolute_warehouse() {
        assert!(!is_within("/srv/warehouse", "srv/warehouse/db/t"));
        assert!(!is_within("file:///srv/warehouse", "srv/warehouse/db/t"));
        assert!(!is_within("srv/warehouse", "/srv/warehouse/db/t"));
        assert!(!is_prefix_within("/srv/wh/t", "srv/wh/t/data/"));
    }

    /// Containment holds over a drive-letter URL, where the first path segment
    /// is `C:` rather than a bucket or a directory.
    ///
    /// The conversion rules above are tested on their own, but containment is
    /// the security-critical half — a purge deletes what it says is inside the
    /// table — and it reads these URLs through the same segment comparison as
    /// every other location. The sibling cases are the ones that matter: a
    /// neighbouring table must not be inside, and neither must one whose name
    /// merely starts with this one's.
    #[test]
    fn containment_holds_over_a_drive_letter_url() {
        let warehouse = "file:///C:/wh";
        let table = format!("{warehouse}/db/events");

        assert!(is_within(&table, &format!("{table}/metadata/00000-a.json")));
        assert!(is_within(&table, &table));

        assert!(
            !is_within(
                &table,
                &format!("{warehouse}/db/other/metadata/00000-b.json")
            ),
            "a neighbouring table is not inside this one"
        );
        assert!(
            !is_within(&table, &format!("{warehouse}/db/events2/data/f.parquet")),
            "segment-wise, so a name this one is a prefix of is still outside"
        );
        assert!(
            !is_within(&table, "file:///D:/wh/db/events/metadata/00000-c.json"),
            "another drive is another root"
        );
    }

    /// A traversal segment would let a location climb out of the root it
    /// appears to be under.
    #[test]
    fn traversal_is_refused() {
        assert!(!is_within("s3://bucket/wh", "s3://bucket/wh/../evil/t"));
        assert!(!is_within("/srv/wh", "/srv/wh/db/../../etc/passwd"));
    }

    /// `.` is an ordinary object key segment, so it is compared rather than
    /// resolved: `wh/./t` and `wh/t` are two different objects in S3.
    #[test]
    fn a_dot_segment_is_an_ordinary_segment() {
        assert!(is_within("s3://bucket/wh", "s3://bucket/wh/./t"));
        assert!(!is_within("s3://bucket/wh/./t", "s3://bucket/wh/t"));
        assert!(!is_within("s3://bucket/./wh", "s3://bucket/wh/t"));
    }

    /// An empty segment is a real segment in an object store, and this is the
    /// assertion that stops a signed request from addressing a key outside the
    /// table it was authorized for: `bucket//wh/db/t/x` is the key
    /// `/wh/db/t/x`, which no table named `wh/db/t` contains.
    #[test]
    fn a_doubled_slash_is_a_different_object_store_location() {
        assert!(!is_within("s3://bucket/wh", "s3://bucket//wh//db/t"));
        assert!(!is_within("s3://bucket/wh/db/t", "s3://bucket//wh/db/t/x"));
        assert!(!is_within("s3://bucket/wh/db/t", "s3://bucket/wh//db/t/x"));
        // The ordinary spelling is unaffected.
        assert!(is_within("s3://bucket/wh/db/t", "s3://bucket/wh/db/t/x"));
    }

    /// A trailing slash on the *root* is notational — every operator writes
    /// both spellings of a warehouse — so it is trimmed before comparison.
    #[test]
    fn a_trailing_slash_on_the_root_is_notational() {
        assert!(is_within("s3://bucket/wh/", "s3://bucket/wh/db/t"));
        assert!(is_within("s3://bucket/wh", "s3://bucket/wh/db/t"));
        assert!(is_within("s3://bucket/wh/", "s3://bucket/wh/"));
    }

    /// Both spellings of an authority-less URI name one location, so the
    /// leading slash the second one carries must not become a segment.
    #[test]
    fn the_authority_less_spelling_agrees_with_the_ordinary_one() {
        assert!(is_within("s3://bucket/wh", "s3:/bucket/wh/db/t"));
        assert!(is_within("s3:/bucket/wh", "s3://bucket/wh/db/t"));
    }

    /// On a filesystem a doubled slash really is a typo: POSIX collapses
    /// interior separators, and nothing signs a `file://` request.
    #[test]
    fn a_doubled_slash_is_folded_on_a_filesystem() {
        assert!(is_within("/srv/wh", "/srv/wh//db/t"));
        assert!(is_within("file:///srv/wh", "file:///srv/wh//db/t"));
    }

    #[test]
    fn the_scheme_is_case_insensitive() {
        assert!(is_within("s3://bucket/wh", "S3://bucket/wh/t"));
    }

    /// Bucket and key are case-sensitive in every object store here, so a
    /// differently-cased key is a different object and must not be admitted.
    #[test]
    fn the_path_is_case_sensitive() {
        assert!(!is_within("s3://bucket/wh", "s3://bucket/WH/t"));
    }

    /// The bound every handler builds. `db` is the namespace, `events` the
    /// table, so under the default scope the resource's storage lives under
    /// `.../wh/db/events` and nothing wider is accepted.
    fn table_bound() -> LocationBound {
        LocationBound::new(
            LocationScope::Table,
            "s3://bucket/wh",
            "s3://bucket/wh/db",
            "events",
        )
    }

    fn warehouse_bound() -> LocationBound {
        LocationBound::new(
            LocationScope::Warehouse,
            "s3://bucket/wh",
            "s3://bucket/wh/db",
            "events",
        )
    }

    #[test]
    fn ensure_reports_a_bad_request_with_both_locations_named() {
        let err = warehouse_bound().ensure("s3://elsewhere/t").unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
        let msg = err.to_string();
        assert!(
            msg.contains("s3://elsewhere/t"),
            "names the rejected location"
        );
        assert!(msg.contains("s3://bucket/wh"), "names the warehouse");
    }

    #[test]
    fn an_empty_location_is_refused() {
        assert!(warehouse_bound().ensure("").is_err());
        assert!(warehouse_bound().ensure("   ").is_err());
        assert!(table_bound().ensure("").is_err());
    }

    #[test]
    fn ensure_accepts_the_ordinary_case() {
        assert!(warehouse_bound().ensure("s3://bucket/wh/db/t").is_ok());
        assert!(table_bound().ensure("s3://bucket/wh/db/events").is_ok());
        assert!(
            table_bound()
                .ensure("s3://bucket/wh/db/events/data/f.parquet")
                .is_ok(),
            "a sub-layout under the resource's own prefix is its own business"
        );
    }

    /// The whole point of the default scope. Under `Warehouse` this location is
    /// accepted, and a caller with `Update` on `db.events` alone is credentialed
    /// for `finance/secret` — a prefix its policy never mentioned.
    #[test]
    fn another_namespaces_prefix_is_refused_under_the_default_scope() {
        let other = "s3://bucket/wh/finance/secret";

        assert!(
            warehouse_bound().ensure(other).is_ok(),
            "the loose scope is what it says it is"
        );
        assert!(
            table_bound().ensure(other).is_err(),
            "the default scope refuses another namespace's prefix"
        );
    }

    /// And a sibling *table* in the caller's own namespace, which is the same
    /// hole one level down: a Cedar policy can name an individual table.
    #[test]
    fn a_sibling_tables_prefix_is_refused_under_the_default_scope() {
        assert!(table_bound().ensure("s3://bucket/wh/db/salaries").is_err());
    }

    /// The sibling-spelling hazard reaches the tighter bound too.
    #[test]
    fn a_sibling_spelling_of_the_resource_prefix_is_refused() {
        assert!(
            table_bound()
                .ensure("s3://bucket/wh/db/events-evil")
                .is_err()
        );
        assert!(table_bound().ensure("s3://bucket/wh/db/events2").is_err());
    }

    /// The bound is the canonical prefix, and the canonical prefix is what the
    /// registries assign. If these two ever disagree, every default location
    /// this catalog creates fails its own check.
    #[test]
    fn the_default_location_a_registry_assigns_passes_its_own_bound() {
        let assigned = canonical_prefix("s3://bucket/wh", &["db".to_string()], "events");
        assert_eq!(assigned, "s3://bucket/wh/db/events");
        assert!(table_bound().ensure(&assigned).is_ok());

        // A trailing slash on the warehouse must not produce `wh//db/events`.
        assert_eq!(
            canonical_prefix("s3://bucket/wh/", &["db".to_string()], "events"),
            "s3://bucket/wh/db/events"
        );

        // Nested namespaces nest in the path.
        assert_eq!(
            canonical_prefix(
                "s3://bucket/wh",
                &["a".to_string(), "b".to_string()],
                "events"
            ),
            "s3://bucket/wh/a/b/events"
        );
    }

    /// An unrecognised scope is a startup failure, never a guess. Guessing tight
    /// breaks a deployment that meant loose; guessing loose removes a security
    /// bound without saying so.
    #[test]
    fn an_unknown_scope_is_refused_rather_than_defaulted() {
        assert_eq!(LocationScope::parse("table").unwrap(), LocationScope::Table);
        assert_eq!(
            LocationScope::parse(" WAREHOUSE ").unwrap(),
            LocationScope::Warehouse
        );
        assert!(LocationScope::parse("namespace").is_err());
        assert!(LocationScope::parse("").is_err());
        assert_eq!(LocationScope::default(), LocationScope::Table);
    }

    /// The rule that keeps a provider from becoming a confused deputy: no
    /// configured scope is no scope, not universal scope.    /// The rule that keeps a provider from becoming a confused deputy: no
    /// configured scope is no scope, not universal scope.
    #[test]
    fn no_configured_prefix_vends_nothing() {
        assert!(!is_vendable(&[], "s3://bucket/wh/db/t"));
        assert!(!is_vendable(&[], "gs://anything/at/all"));
    }

    #[test]
    fn vending_follows_the_same_containment_as_confinement() {
        let allowed = vec!["s3://bucket/wh".to_string()];
        assert!(is_vendable(&allowed, "s3://bucket/wh/db/t"));
        assert!(
            is_vendable(&allowed, "s3a://bucket/wh/db/t"),
            "scheme alias"
        );
        assert!(
            !is_vendable(&allowed, "s3://bucket/wh-evil/t"),
            "sibling prefix"
        );
        assert!(!is_vendable(&allowed, "s3://other/wh/t"), "other bucket");
        assert!(
            !is_vendable(&allowed, "s3://bucket/wh/../evil/t"),
            "traversal"
        );
    }

    /// The check a `registerTable` performs before it publishes anything, in the
    /// `iceberg::Error` vocabulary the backend that runs it speaks.
    #[test]
    fn a_declared_location_outside_the_bound_is_refused() {
        assert!(
            table_bound()
                .ensure_iceberg("s3://bucket/wh/db/events")
                .is_ok()
        );

        let err = table_bound()
            .ensure_iceberg("s3://bucket/wh/finance/secret")
            .unwrap_err();
        assert_eq!(err.kind(), iceberg::ErrorKind::DataInvalid);
        assert!(err.to_string().contains("s3://bucket/wh/finance/secret"));
        assert!(err.to_string().contains("s3://bucket/wh/db/events"));
    }

    /// The sibling-prefix hazard reaches this caller too.
    #[test]
    fn a_declared_sibling_prefix_is_refused() {
        assert!(
            warehouse_bound()
                .ensure_iceberg("s3://bucket/wh-evil")
                .is_err()
        );
    }

    #[test]
    fn a_list_prefix_must_go_below_the_root() {
        assert!(is_prefix_within("s3://bucket/wh/t", "s3://bucket/wh/t/"));
        assert!(is_prefix_within(
            "s3://bucket/wh/t",
            "s3://bucket/wh/t/data/"
        ));
        // Matches `s3://bucket/wh/t2/...` as a raw string, so it is not inside.
        assert!(!is_prefix_within("s3://bucket/wh/t", "s3://bucket/wh/t"));
        assert!(!is_prefix_within("s3://bucket/wh/t", "s3://bucket/wh/"));
        assert!(!is_prefix_within("s3://bucket/wh/t", "s3://other/wh/t/"));
    }

    #[test]
    fn any_one_prefix_is_enough() {
        let allowed = vec!["s3://a/wh".to_string(), "s3://b/wh".to_string()];
        assert!(is_vendable(&allowed, "s3://b/wh/t"));
        assert!(!is_vendable(&allowed, "s3://c/wh/t"));
    }
}

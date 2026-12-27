# Changelog

All notable changes to Rustberg are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the major version is `0`, a minor bump may carry breaking changes.

## [0.9.0] - 2026-12-27

Security and correctness across the server, and three fixes for programs that
embed it. Configuration files, Helm values and policy sets may need the changes
marked *Breaking*.

### Security

- **Remote signing** could be led to another bucket: by a `Host` header sent
  beside the URI, or by a host S3 does not know, which it reads as a bucket name.
  The signature now covers the host of the URI that was checked, and only S3's own
  endpoints or the configured one are accepted.
- **Remote signing is a closed list.** Each of twelve S3 operations has its query
  parameters and `x-amz-*` headers; anything else is `400` naming it.
- **A policy that reads as a restriction and restricts nothing does not load:** a
  misspelled annotation, a mask that names no column or label, a restriction on a
  `forbid`, a template, a policy no request can satisfy.
- **A row filter on a column whose type was promoted, or on a dropped partition
  source,** could hand out files it should have withheld, graded `architectural`.
- **A caller restricted by a row filter or column mask can no longer read the policy
  set**, which names what the restriction hides.
- **Moving a table or view to another namespace** needs `Manage` on it: it changes
  which policies apply.
- Names, tenants, subjects and roles cannot contain characters that render as
  nothing, line separators, or spaces other than the ordinary one.
- A vended GCS credential can no longer change who else may reach an object.
- An unsupported catalog URL is reported without its password.
- Approving or revoking a grant is recorded before it takes effect. Asking for
  access under a mount no longer reveals which tables exist there.

### Added

- `AppError::CatalogInUse` and `AppError::CatalogUnreadable`: a host can tell a
  catalog that is busy from one it cannot read, without searching the message. A
  permission or I/O failure is neither.
- `[server] tenant_id` names the operator's tenant in the configuration file.
- **Certificates renew without a restart**: the files are read again every minute.
- **The audit file can be rotated** by renaming it; no signal is needed.
- `rustberg_audit_records_lost_total` and `rustberg_events_dropped_total`.
- Vended credentials carry the property their client renews them by, and their
  expiry, on S3, GCS and Azure.
- Policy rollback takes `expected_sequence`, as an update does.
- `purpose` on an in-process request, for a principal that has several.
- `[server] host` may be a host name.

### Changed

- **Breaking (configuration):** outside `--dev` the warehouse location is required,
  as the catalog location was.
- **Breaking (configuration):** `[credentials.signing]` takes `endpoint`, a URL,
  and `path_style` in place of `endpoint_host` and `url_style`.
- **Breaking (policies):** see *Security*. `@id`, `@description`, `@doc` and
  `@advice` are the annotations that only describe. A policy text is at most
  256 KiB.
- **Breaking (API):** a token that cannot be checked because the identity provider
  is down is `503`, not `401`. Assigning a UUID to a table or view that has another
  is `409`. A plan too large to repeat its filter for every file is refused.
- **Breaking (Helm):** an ingress needs `rustberg.server.trusted_proxies`. The
  grace period defaults to 75 seconds and must leave 60 after the shutdown delay.
  Memory is 256 MiB requested, 1 GiB at most; there is no CPU limit.
- **Breaking (library):** `Session::list_namespaces`, `list_tables` and
  `list_views` return everything the caller may see. The `_page` forms return one
  page, whose `next` is the request for the following one. `session::page`,
  `session::page_after` and `FilteredPage::next_page_token` as a field are gone;
  start with `PageRequest::first`.
- **Breaking (library):** `CatalogClosed` is `CatalogUnavailable::Closed`.
  `Capabilities` is `write`, `views` and `scan_planning`.
  `TableCommit::create` takes the staged table, and
  `PolicyStore::append` the revision it follows. Removed `Capability`,
  `UnreachableStore`, `OptionalPrincipal`, `Authenticator::auth_method`,
  `RustbergConfig::{sample, to_toml}`, `HealthStatus::unhealthy` and the unused
  fields of `ApiKey`.
- `--dev` with a configuration file keeps the catalog in memory unless the file
  names one.
- `generate-config` prints the annotated example, and never overwrites a file.
- A `rest` mount uses the namespace separator its remote announces.
- **Faster:** metadata in use is kept in memory (64 MiB at most), so a load, plan,
  signature or commit no longer reads and parses it again. Listings read labels
  once per page and policy restrictions once per policy set.
- redb 5, jsonwebtoken 12, google-cloud-auth 1.20. The catalog file format is
  unchanged.

### Fixed

- **Paging through a `Session` never got past the first page**, or ended early and
  left entries out without saying so.
- **A process killed during its first start left a catalog file that no later start
  could open.** The file now appears only once it is complete. Delete one that an
  older version left behind; it never held anything.
- **Scan plans lost rows** when a filter named a column promoted from `int` to
  `long` or alike, a required field of an optional struct, or the source of a
  `truncate` partition over decimals, binary values or non-ASCII text. A plan whose
  equality deletes would not reach older files is refused.
- **A redb listing could hang or lose entries** beside a name with characters such
  as emoji.
- **A Postgres commit whose outcome is unknown** no longer deletes the metadata it
  may have recorded.
- Staged tables no longer live in one replica's memory: any replica can commit
  them.
- **In the container image and the Linux releases,** `rustberg bench` crashed, and a
  policy set could be refused at startup with "recursion limit reached".
- A request that hits a bug is answered `500`; before, it ended the process.
- One identity-provider outage no longer costs every request a full timeout, and
  callers arriving together share one key fetch.
- Storing answers for `Idempotency-Key` is bounded at 128 MiB.
- Remote signing works for virtual-host endpoints with a port, batch deletes up to
  2 MiB, and AWS China and GovCloud.
- GCS vended credentials can list their own table.
- The impact review says when it did not look at the whole catalog.
- `/ready` reports the application it belongs to when a process holds several.
- **Console:** signing out or an expired session clears what the last user saw. A
  policy draft survives leaving the page and is saved against the revision it
  began from. Dialogs keep the keyboard focus inside.
- A host that enables `jsonwebtoken`'s other cryptography backend no longer makes
  the first bearer token panic.
- `/ready` succeeds when the warehouse is a whole bucket.
- A commit to a missing table names it once, in the wording Java clients
  recognise.

## [0.8.0] - 2026-12-26

A security and correctness release, with a smaller library and configuration
surface. Databases, configuration files and Helm values need the changes under
*Breaking*.

### Security

- **A bearer token naming a published signing key could crash the server.** The
  JWT library had no cryptography backend compiled in, so OIDC login did not
  work and the first real verification panicked. RSA, EC and Ed25519 tokens are
  now verified, and accepted by default.
- **Policy administration** belongs to the operator's tenant (`--tenant-id`). An
  `admin` of any other tenant can no longer read or change the policy set.
- **Column masks** cover every field that ever carried the masked name. A client
  filter on a masked column is `403`: which files matched would reveal its
  values.
- **Pre-signed plans** cover only storage that the namespace's warehouse
  governs. A malformed binary literal in a filter cannot crash the server.
- **Remote signing** reads `x-amz-copy-source` exactly as S3 does, and does not
  sign object-lock or governance-bypass headers.
- **One table's storage cannot overlap another's.** A location equal to, inside
  or around another table's or view's is `400`, checked in the transaction that
  records it. Before, a table and a namespace sharing a name shared a prefix.
- Withdrawn signing keys stop working when the JWKS cache expires. Unreadable
  bytes in `X-Forwarded-For` no longer hide the client address.
- In-process, creating a nested namespace is decided by its parent's owner, as
  over HTTP.
- Plain HTTP is never a silent default, and generated key files are readable by
  their owner only.
- `parquet` 58.4.2, for RUSTSEC-2026-0595.
- **Releases:** the publishing job runs no npm and compiles nothing, Actions are
  pinned by commit, and nothing is released before the tests pass.

### Added

- **Transactions create tables.** `POST /v1/transactions/commit` accepts staged
  tables, so several new tables appear together with their data.
- **`App::shutdown()`** finishes changes in progress, delivers queued events,
  flushes the audit trail and closes the catalog. The server does this on
  `SIGTERM`.
- **`Session`** gains `stage_table`, `commit_transaction`, `register_table` and
  `unregister_table`.
- `PUT /management/v1/policies` accepts `expected_sequence` and answers `409` if
  the policy set has moved. The console uses it and keeps your draft.
- `rustberg_request_duration_seconds`, a histogram; `rustberg_requests_total`
  gains `route` and `status`.
- **Helm:** `rustberg.policy`. Unknown values are refused.

### Changed

- **Breaking (listings):** a listing without `pageToken` returns everything, as
  the REST spec requires, or `400` above 100,000 entries. Send `pageToken=` to
  start paging.
- **Breaking (API):** `unregister` answers `200` with the metadata location and
  metadata. `renameTable` answers `204`. Naming a key in both `removals` and
  `updates`, or reusing an `Idempotency-Key` for another request, is `422`. A
  request that runs out of time is `504` `CommitStateUnknownException`.
- **`Idempotency-Key`** works on every mutation, `DELETE` included, and executes
  once across replicas.
- **Breaking (configuration):** `api_key_enabled`, `jwt_enabled` and
  `tls.enabled` are gone: configuring a mechanism enables it. Outside `--dev`
  the server needs a certificate or `insecure_http = true`. `[tls]` is honoured.
  `duration_seconds` (900–43200) and `presign_ttl_seconds` (1–604800) are checked
  at startup.
- **Breaking (storage):** a catalog created by an earlier version is refused.
  Create a fresh database or file.
- **Breaking (metrics):** removed `rustberg_auth_attempts_total`,
  `rustberg_rate_limit_exceeded_total`, `rustberg_errors_total`,
  `rustberg_build_timestamp_seconds` and the `operation="any"` series of
  `rustberg_catalog_operations_total`.
- **Breaking (container):** the image reads `/etc/rustberg/config.toml` and sets
  no other defaults, so it starts only once you choose TLS or
  `RUSTBERG_INSECURE_HTTP=true`. The Compose volume is `/var/lib/rustberg`.
- **Breaking (Helm):** `replicaCount` defaults to 1; more needs configured
  credentials. A warehouse is required. The bucket, container and GCS storage
  values are gone.
- **Breaking (library), building:** one `build()`, with Cedar always deciding.
  An app with nothing configured denies everything; `with_open_access()` is the
  opt-out. Removed `build_with_api_keys`, `with_auth_enabled`,
  `with_rate_limiting` and `with_strict_rate_limiting`. By default only repeated
  failed logins are limited.
- **Breaking (library), types:** `ApiKeyStore` is `get_by_prefix`. Rate limits
  are `Quota` and `Lockout`. `parse_predicate` and `parse_policy_predicate` are
  `Filter` and `ColumnHistory`. `ReloadableAuthorizer::swap` returns `bool`.
  `CatalogStore` has new listing, property and unregister signatures. Removed
  `DenyAllAuthorizer`, `StartupDiagnostics`, `Principal::system`,
  `PrincipalType::{Service, System}`, `AuthMethod::Internal` and unused
  `AuthError` variants.
- A mask on a renamed or dropped column follows the field. A row filter whose
  column name is ambiguous selects no rows.
- A `rest` mount whose remote does not list its `endpoints` serves no views. The
  mount key `warehouse` selects one of the remote's.

### Fixed

- **Commits:** a client that disconnects no longer cuts a change short.
  Concurrent namespace property updates all survive. Metadata files from refused
  attempts are deleted, as are expired ones when the table asks for it.
- **Purge and unregister** cannot miss a commit that succeeded alongside them,
  and purge removes metadata files the log no longer names. Unregister honours
  `rustberg.protected`.
- **Planning:** deletion vectors that share a Puffin file stay distinct. Filters
  follow field ids into the snapshot's schema. Out-of-range temporal values are
  an error. `snapshots=refs` changes only the snapshot list.
- **Credentials:** GCS vending exchanges the service-account key for a token
  that can be downscoped. An Azure SAS cannot outlive its delegation key.
  `s3a://` and `s3n://` tables can be pre-signed.
- **Identity:** one unusable key no longer fails a whole JWKS. A provider outage
  is not reported as a bad credential. IPv4-mapped peers are normalized.
- **Policy:** listings agree with loads under tag-based policies. Impact review
  takes labels into account. A slow policy install cannot replace a newer one.
- **Federation:** a `rest` mount uses the remote's `prefix`, reports a missing
  root, and loses nothing when the remote ignores `pageSize`.
- **Server:** the 10 MB body limit applies and answers `413`. The health check
  works over HTTPS. `/metrics` counts requests.
- **Console:** listings load every page, and a slow answer no longer replaces a
  newer one.
- **Benchmarks:** `rustberg bench` and the CI gate run the same scenarios, and
  report a `304` separately.
- **Packaging:** image defaults no longer override a mounted configuration. Helm
  `tls.enabled` passes the certificate and probes over HTTPS, and
  `networkPolicy.egress.to` renders valid rules. The Compose dev server starts.

## [0.7.0] - 2026-12-07

Access a data owner approves: for one table, one purpose and a fixed term.

### Added

- **Grants.** `POST /management/v1/namespaces/{ns}/tables/{table}/grants` asks
  for read access with a purpose the credential attests, a term in days and a
  reason; the answer is the same `202` whether or not the table exists. Whoever
  holds `Manage` on the table approves, denies or revokes (`…/grants/{id}/…`),
  never their own request; `GET /management/v1/grants` is the caller's inbox.
  While an approved grant matches caller, table and purpose, a `Read` carries
  `context.grant`; a default permit tests it. `[grants] max_days` (default 90).
- **Events:** `accessRequested` when someone asks.
- **Audit:** a `grant` action (request, approve, deny, revoke), and `grant_id`
  on every read made under a grant.
- **Console:** an **Access** place: ask, review and revoke, with a badge for
  pending requests. A table you may not see offers **Ask for access**.
- `GET /auth/context` returns the caller's `purposes`.

### Changed

- **Breaking (console):** ⌘3 opens Access; You moves to ⌘4.
- **Breaking (Postgres):** schema version 3 adds `rustberg_tables.grants`; create
  a fresh database.
- **Breaking (library):** `CatalogStore::table_labels`/`set_table_labels` are
  `table_governance`/`update_governance` (one atomic edit of labels and grants)
  plus `governed_tables`.

### Fixed

- **Console:** opening a table in a namespace that fails to load no longer
  re-requests that namespace without end.

## [0.6.0] - 2026-12-07

Classification under policy: labels that masks follow through a rename, a purpose
the credential attests, an audit trail with a published schema, and an event on
every table change.

### Added

- **Labels.** `createTable` takes `labels` in the REST spec's shape (field ids
  are the request's and follow the columns the catalog renumbers); `loadTable`
  serves them; `GET|PUT /management/v1/namespaces/{ns}/tables/{table}/labels`
  reads and replaces them. A write is `Manage` on the table and moves the
  `loadTable` ETag. Stored by redb and Postgres; a mount keeps none.
- **Masking by label:** `@mask_label("classification=pii")` beside
  `@column_mask`. Object labels are Cedar tags on `Table`
  (`resource.hasTag("training")`).
- **Purpose:** `context.purpose`, from a JWT claim (`purpose_claim`) or an API
  key's `purposes`. `Rustberg-Purpose` selects among them; naming any other is
  `403`.
- **Events:** `[events]` posts a CloudEvent (Lakekeeper's shape) on every table
  create, commit, register, rename and drop. At most once; never delays a commit.
- **Audit:** `purpose` and `user_agent` on every record; a JSON Schema at
  `/schemas/audit/v1.json`; DDL for landing the trail as an Iceberg table.
- **Console:** labels in the schema view, editable in place.

### Changed

- **Breaking:** masks from several permits intersect over field ids, so a name
  mask and a label mask selecting one field both withhold it.
- **Breaking (library):** `Obligations::column_masks` is `Vec<Mask>`.
- **Breaking (Postgres):** schema version 2 adds `rustberg_tables.labels`; create
  a fresh database.

### Fixed

- **A pre-signed scan plan no longer brings deleted rows back.** Pre-signing
  turned every `file-path` into a URL, while a position delete names its data
  file by the original location, so a reader matched nothing and returned
  deleted rows — erasures included. Every delete file now carries
  `referenced-data-file` (from the manifest, or from its `file_path` bounds when
  it targets one file), and a restricted plan carrying a partition-scoped
  position delete is refused with `501` instead of answered wrong. Deletion
  vectors, which cannot be applied without that field, were affected on every
  plan, restricted or not.

### Security

- `url` 2.5.9 (RUSTSEC-2026-0592: stack overflow in `Url::origin()` on nested
  `blob:` URLs).
- `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650: `RawValue`
  validation and nesting depth); yanked `pin-project-lite` 0.2.17 replaced.
- The crates.io `publish` job pins every action by commit; the release job
  downloads only the binaries it packages.
- `SECURITY.md`: how to report, what counts, which versions are fixed.

### Documentation

- A **Status** section on the documentation index: release policy, conformance,
  formats, what is not built.

## [0.5.0] - 2026-11-20

Enforcement you can see: how strongly each restriction holds, what any principal
would get, and what a policy change does to whom.

### Added

- **`Rustberg-Enforcement` header** on `loadTable` and `planTableScan`: `none`,
  `architectural`, or `cooperative;columns="…";masked` (RFC 9651). Graded against
  the partition specs the table's live files were written under; a mask is always
  cooperative.
- **What-if:** `GET /management/v1/namespaces/{ns}/tables/{table}/explain` — what a
  principal in your tenant would be granted, with the grade and the partition
  change that would make it architectural.
- **Consequence review:** `POST /management/v1/policies/impact` lists who gains or
  loses which action on which table and on the policy set. Bounded; says what it
  checked.
- **Access by table:** `GET /management/v1/namespaces/{ns}/tables/{table}/access`.
- **Console:** the grade in *What you can see*, **View as**, *Who can read this*, a
  review that leads with consequences, and a copyable **Reference** on refusals.
- **Audit:** one `sign_request` record per restricted plan, with file count and
  grade; `schema_version` on every record; `client_request_id`.
- **The five-minute proof:** `docker compose --profile demo run --build --rm demo`,
  every printed claim asserted, run in CI.
- **CI:** Apache's REST Compatibility Kit on both backends (`just rck`), with two
  named exclusions.

### Changed

- **Breaking:** the server always mints `X-Request-Id`; a client's id is recorded
  as `client_request_id`.
- **Breaking (wire):** `residual-filter` is sent only when policy restricts the
  caller's rows, as the Iceberg expressions spec recommends.
- **Breaking:** the compose `storage` profile runs RustFS (MinIO's images are gone
  from Docker Hub); `examples/minio.toml` is now `examples/s3-local.toml`.
- `credentials.signing.endpoint_host` accepts `http://host:port`.
- Cedar 4.15.

### Fixed

- A warehouse with a trailing slash put tables at `…//db/t`.
- A bare-path warehouse was advertised as a path and refused under its `file://`
  spelling.
- Pre-signed URLs were always `https`, so unusable against an HTTP S3 endpoint.
- Found by Apache's REST Compatibility Kit:
  - View errors were typed and worded as table errors ("Table does not exist" for
    a view); a name taken by the other kind now says so.
  - A failed commit requirement was retried ten times before it was reported;
    it is reported at once, in the reference wording.
  - Creating in a missing namespace was reported as a missing table. Creating
    in a namespace the caller cannot see answers the same way.
  - A staged create left the staged document in the metadata log.
  - Snapshots and view versions were listed in no stable order.
  - A table or view whose metadata file was gone could not be dropped.
  - Invalid metadata is `400 IllegalArgumentException`, as in the reference.
- Three error messages carried indentation from reflowed source.

### Security

- Policy text is parsed with a depth limit; a deeply nested policy aborted the
  process with a stack overflow.
- RUSTSEC-2026-0543 (`chrono`, unmaintained, via `arrow`) is ignored with its
  reason.

## [0.4.1] - 2026-11-05

### Fixed

- **Published to crates.io.** 0.4.0 shipped binaries, images and the Homebrew
  formula, but not the crate; 0.4.1 is the same release, with it.

## [0.4.0] - 2026-11-05

iceberg-rust 0.11, a built-in web console, and API keys a policy can name.

### Changed

- **API keys are principals named after their configured `name`**:
  `Rustberg::ApiKey::"svc-etl"`. Rules written as `Rustberg::User::"…"` for a
  key never matched and must use `ApiKey`; rules on groups are unaffected.
  Embedders: a `Principal` of type `ApiKey` evaluates as `Rustberg::ApiKey`, and
  actions apply to `[User, ApiKey]`.
- **iceberg-rust 0.11.** Public signatures naming `iceberg` types now name 0.11
  types.
- **Minimum Rust is 1.95.**
- **Cedar 4.14.** A permit whose action can never apply to its principal or
  resource type is still refused at load, though Cedar now reports it as a
  warning.
- **Metadata files follow a moved table**: after a `location` change, the next
  metadata file is written under the new location's `metadata/`, as Java does.

### Added

- **Homebrew**: `brew install hupe1980/tap/rustberg` on macOS (Apple Silicon)
  and Linux.
- **Web console at `/ui/`**, embedded in the binary: browse the catalog as the
  signed-in identity, see what is restricted for you, edit policy with a reviewed
  diff, restore revisions with undo, copy client configuration. Turn it off with
  `[server.ui] enabled = false`, or build without the `ui` feature.
- **Key rotation without downtime**: entries sharing a `name` are one principal
  with several secrets; they must agree on `tenant` and `roles`.
- **`principal_type`** in every audit record, beside `principal_id`.
- **`GET /management/v1/policies/revisions/{sequence}`**: one earlier revision,
  with its source.
- **`variant` columns**, including masks over them.
- **`first-row-id`** on every data file a v3 plan returns.

### Fixed

- **An invalid `policy_file` no longer bricks a new catalog.** On first start
  it was stored before it was validated, so the server refused every later
  start, even with the file corrected. It is now refused and nothing is stored.
- **API keys had a random per-start identity**, so no rule could name one and
  their audit trail broke at every restart and across replicas.
- From iceberg-rust 0.11, through the planner: `bucket` pruning of pre-1970
  nanosecond timestamps; data columns named `pos` or `file_path`;
  `case-sensitive: false` reaching filter binding; plans over manifests whose
  partition spec lost a source column.

### Security

- **`write.metadata.path` never moves the catalog's own writes**: they always go
  to `<location>/metadata/`, since iceberg-rust 0.11 would follow the property
  anywhere the catalog's storage role reaches.
- **Dependency advisories cleared**: rustls 0.23.46, rustls-webpki 0.103.16,
  webpki-roots 1.0.11, tokio 1.54.1, zstd 0.13.4. thrift and pin-utils are
  ignored in `deny.toml` with their reasons.

## [0.3.0] - 2026-09-18

Correctness release, from an audit of the enforcement paths. Three defects, all
in the direction that grants or discloses more than policy intended, plus two
controls that make a claim check itself.

### Fixed

- **A signed request could address an object outside the table it was authorized
  for.** Containment dropped empty path segments before comparing, so
  `https://bucket.s3…//wh/db/t/x` was checked as the key `wh/db/t/x` — inside the
  table — while the signature covered `/wh/db/t/x`, which no table contains. An
  object-store key is an opaque byte string and a doubled slash is part of it, so
  empty segments are now preserved for every scheme but `file`, where POSIX
  really does collapse them. This restores the rule the signer is built on: the
  string checked, the string signed and the string handed back are one string.
- **`planTableScan` refused a table whose `loadTable` had told the client to plan
  server-side.** A `@row_filter` naming a column the table does not have — the
  ordinary shape of a tenant-wide permit — was published as the constant `false`
  on `loadTable` and answered `403` by the planner. Such a branch now selects no
  files, which is what the wire already said. The published restriction, the
  scan task's `residual-filter` and the predicate the plan prunes by all come
  from one function, so they cannot disagree again.
- **A masked column could be dropped from `read-restrictions`.** Which field
  encloses which was inferred by splitting the dotted name Iceberg renders
  nesting with, and a top-level column legitimately called `user.ssn` was treated
  as a child of a struct called `user`. A policy masking both published a
  projection for `user` alone, so the column it named by hand came back unmasked.
  Ancestry now comes from the schema's own structure.

### Added

- **`referenced-by` is honoured on every load.** The spec's view-chain parameter —
  the views a table or view was reached through, outermost first — is parsed and
  recorded in the audit record as `referenced_by`, so the trail can answer *how
  did this request say it got here* and not only *what did it touch*.

  It is a caller's claim and grants nothing: every load is still authorized
  against the caller alone, and the chain is recorded, never consulted. The raw
  parameter is split on commas **before** it is percent-decoded, because a view
  name containing a comma arrives as `%2C` and decoding first turns one view into
  two. A chain that cannot be read is dropped rather than refused, and an absent
  one leaves the field off the record entirely.

- **A daily check that upstream specifications have not moved.** The Iceberg REST
  OpenAPI document carries no version, lives on a branch and produces no release
  event, so six fields have landed in it without anything firing. The four
  documents every conformance claim is read from are now pinned by digest in
  `.github/spec-pins.toml`, re-fetched by a scheduled `spec-drift` job, and a move
  fails the build. `just spec-check` asks the same question by hand;
  `just spec-pins` re-stamps after the change has been read.

  It pins digests rather than committing the documents because the retrieved
  corpus is gitignored, so a CI checkout has nothing to diff against. Rendered
  HTML pages are deliberately excluded: they re-render on every site build, and a
  check that cries wolf is one nobody reads.

### Security

- **`rustls` 0.23.43 → 0.23.45**, for
  [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285): TLS 1.3
  handshake messages were accepted across encryption-level boundaries. The
  transcript stays authenticated, so a handshake could not be altered or
  completed by a network attacker; the effect is that a peer could send in
  plaintext what should have been encrypted.

### Changed

- **Breaking (wire):** a scan task's `residual-filter` now spells its policy half
  with `left`/`right` and an `IdReference`, rather than the deprecated
  `term`/`value` form. It is the same predicate and the same form the table's
  `read-restrictions` already carried — both are built by one function now, so
  they cannot disagree — but a client that pattern-matched on `term` will not
  recognise it.
- **Breaking:** a location containing an empty path segment is now refused rather
  than silently normalised. `s3://bucket//wh` and `s3://bucket/wh` are different
  prefixes. A trailing slash on a warehouse remains notational, and `file://`
  paths are unaffected.
- `rustberg policy verify` is **not** added, but the reasoning that said policy
  overlap analysis was impossible has been corrected: it is decidable for Cedar,
  and needs an SMT solver this binary deliberately does not carry.

## [0.2.0] - 2026-09-13

Governance release. Rustberg now speaks the Iceberg REST spec's **Read
Restrictions** extension, and a restricted table is delegated at file
granularity instead of being refused delegation outright.

### Added

- **`read-restrictions` on `loadTable`.** A table whose matching permits carry
  `@row_filter` or `@column_mask` returns the spec's `required-row-filter` and
  `required-column-projections`, with columns addressed by field id. It never
  relaxes what is withheld: such a table still receives no storage credential and
  no signer block.
- **`scan-planning-mode: server`** in `config` for a restricted table, which the
  spec defines as requiring the client to plan through `planTableScan`. A client
  that obeys never reads the excluded files' manifests.
- **Pre-signed URLs in scan plans.** For a restricted table, each planned file is
  returned as a pre-signed S3 URL rather than a bare path, scoped to exactly the
  files the policy filter selected. The lifetime is
  `credentials.signing.presign_ttl_seconds` (default `900`).
- **`credentials.signing.presign_ttl_seconds`** configuration key.
- **`RequestSigner::presign_get`**, for read-only query-string signing.

### Changed

- **Column masks resolve to field ids** rather than being compared as names, and
  a mask on a struct now withholds the fields beneath it.
- **A mask that no longer resolves is decided by the table's schema history.** A
  name the table once had and no longer does is refused with `403` — it was
  renamed or dropped, and the mask would otherwise withhold nothing. A name the
  table never had is skipped, so a tenant-wide mask does not break every table it
  does not fit.
- **A policy row filter that cannot be expressed for a table publishes `false`**
  rather than being omitted, so a conforming reader returns no rows instead of
  treating the table as unrestricted.
- **`ETag` on `loadTable` now covers which restrictions apply**, not merely
  whether any do. Two callers restricted differently no longer share a validator.
- **`#![forbid(unsafe_code)]`** is now also applied to the binary crate. It
  previously covered the library only.

### Fixed

- **Masked columns leaked through scan plans after a rename.** A `@column_mask`
  matched by name stopped matching when the column was renamed, so the column's
  statistics — and, for a partition column, its values — were served, while the
  same policy still refused a storage credential for the table.
- **Filters using `IdReference` were silently widened to `AlwaysTrue`.** The
  Iceberg spec deprecated the `term`/`value` predicate form in favour of
  `left`/`right` and `child` with references that may carry a field id. Rustberg
  read the shapes but not the id, so every filter written the preferred way lost
  all partition pruning and returned the whole snapshot. In a policy `@row_filter`
  the same gap rejected the id form at load.
- **A mask on a map key** is now refused. The spec forbids projecting a map key,
  because doing so can collapse or null distinct keys.

### Removed

- `is_masked` and `all_partition_source_columns`, whose callers no longer exist.

### Licence

- Relicensed from **Apache-2.0** to **Apache-2.0 OR MIT**, at the user's option.
  `LICENSE` is replaced by `LICENSE-APACHE` and `LICENSE-MIT`.

## [0.1.1] - 2026-09-09

### Changed

- Moved off the yanked `chacha20` 0.10.1.

### Fixed

- Authority-less `file://` URLs are recognised in location containment.

## [0.1.0]

Initial release.

+++
title = "Architecture"
description = "How Rustberg handles an Iceberg request: identity, Cedar policy, routing, a compare-and-swap commit in redb or Postgres, scoped storage access, audit."
weight = 2

[extra]
seo_title = "Architecture: how the Iceberg REST catalog decides and commits a request"
+++
Rustberg is one process: an Iceberg REST API over a small registry, with every
operation decided by Cedar first. The registry holds one metadata *pointer* per
table. Metadata, manifests and data files live in your warehouse, and engines
read them there directly.

```mermaid
graph LR
    Engine[Spark · Trino · DuckDB<br/>PyIceberg · Flink] -->|REST| Auth
    subgraph Rustberg
        Auth[Identity<br/>OIDC · API key] --> Policy[Cedar policy]
        Policy --> Route[Router<br/>by top-level namespace]
        Policy --> Access[Storage access<br/>vending · signing · planning]
        Policy --> Audit[Audit trail]
    end
    Route --> Own[(redb or Postgres)]
    Route --> Mount[(Mounted catalogs)]
    Access --> Warehouse[(Warehouse<br/>S3 · GCS · ADLS · files)]
    Engine -->|reads data files| Warehouse
```

---

## A request, step by step

1. **TLS** ends here, or at a proxy you name with `insecure_http`.
2. **Rate limit** by client address. Too many: `429`.
3. **Identity.** A JWT or an API key becomes a principal with a tenant and roles.
   Not valid: `401`.
4. **Policy.** Cedar decides principal, action and resource; the namespace's
   recorded owner says which tenant the resource belongs to. Refused: `403` if
   the caller may see the resource, `404` if not
   ([why](@/docs/authorization.md#visibility-and-error-codes)).
5. **Routing.** The top-level namespace selects the catalog underneath, or a
   [mount](@/docs/federation.md).
6. **The operation**, and storage access if the client asked for it. A row filter
   or column mask replaces credentials with a server-side plan.
7. **Audit.** The decision is recorded with the rule that made it. A mutation that
   cannot be recorded is refused.

An in-process [`Session`](@/docs/library.md) enters at step 4.

---

## How a commit works

Both backends implement one protocol:

1. Read the current pointer and metadata; check the request's requirements.
2. Write a **new** metadata file under a fresh name. Existing files are never
   overwritten.
3. Swap the pointer, on condition that it still holds the value read in step 1.

Step 3 is a compare-and-swap: a write transaction in redb, a conditional `UPDATE`
in Postgres. Lost updates are therefore impossible. A commit that loses the race
re-reads and tries again with backoff. The client sees `409` only when its
requirements no longer hold or the retries run out, and should then retry with
backoff itself.

| Operation | Atomic |
|---|---|
| Commit to one table or view | Yes |
| Commit to several tables, new ones included | Yes: every pointer moves in one backend transaction, or none does |
| Rename | Yes |
| Rename or transaction across two mounts | Refused with `501`; two catalogs share no transaction |

---

## State

| What | Where | After a restart |
|---|---|---|
| Namespaces, tables, views, policy revisions, labels, grants | The catalog (redb or Postgres) | Kept |
| Table and view metadata | The warehouse | Kept |
| Idempotency receipts | Postgres, or memory with redb | Kept with Postgres |
| API keys | Configuration, hashed in memory | Read again |

API keys are configuration, so there is no key store to protect. Revoking one
takes a restart; for revocation at runtime use OIDC, where your identity provider
owns token lifetime.

---

## Topology

The catalog backend decides it.

**Postgres: any number of replicas.** Pods are stateless and equal, with no
leader. Two replicas that commit to one table at once both succeed, one after a
retry.

**redb: exactly one process.** It locks its file, so a second process fails to
start with *Database already open* instead of corrupting anything. On Kubernetes
that means `replicas: 1` and `strategy: Recreate`; a rolling update would start
the new pod while the old one holds the lock. Reads cannot be scaled out either.

See [catalog and warehouse](@/docs/storage.md) for choosing one.

---

## Design decisions

### Why two catalog backends?

redb makes a useful deployment one binary and one file: no database to run, and a
commit is a local transaction. Its lock limits it to one process. Postgres is for
several replicas, without leader election or a consensus protocol.

### Why a `CatalogStore` trait instead of `iceberg::Catalog`?

Both registries implement Rustberg's own `CatalogStore`, because
`iceberg::Catalog` cannot serve a REST catalog:

- **No server-side commit.** The only commit method is
  `update_table(TableCommit)`; `TableCommit` has private fields and a
  `pub(crate)` builder. Upstream declined to open it (*"users are not supposed to
  build `TableCommit` directly"*) and points to `Transaction`, which derives
  requirements from typed actions. A REST server must apply the
  `(requirements, updates)` it receives verbatim.
- **No views.** The trait has no view methods.
- **No paging.** `list_tables` returns a `Vec` with no cursor, although both
  registries store tables in a sorted index.

Every implementation (`sql`, `rest`, `glue`, `s3tables`) inherits these.
Rustberg still uses the `iceberg` crate for
`TableMetadata`, `Table`, `ViewMetadata`, `FileIO`, `TableRequirement::check`,
`drop_table_data`, and `iceberg-storage-opendal` for cloud object stores. Only
the registry is written here.

Lakekeeper, the closest comparable project, defines its own catalog trait for the
same reasons.

### Why Cedar?

It is a library, not a service, so a decision takes microseconds and cannot be
unreachable. Policies are checked against a schema before they load, and the
engine reports which rule decided, which is what the audit trail records.

---

## Next steps

- [Security](@/docs/security.md): what is enforced, and where enforcement stops
- [Performance](@/docs/benchmarks.md): measured figures

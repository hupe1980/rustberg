+++
title = "Library"
description = "Use Rustberg as a Rust crate: an Apache Iceberg catalog with Cedar policy in your process, with or without the REST API."
weight = 14

[extra]
seo_title = "Embed an Iceberg catalog in a Rust service"
+++
The catalog, policy engine and credential vending as Rust types: the server's
operations, authorized the same way, with no router.

## Two ways in

```rust
let app = App::builder()
    .with_catalog_url("file:///var/lib/rustberg/data")   // a directory, or postgres://…
    .with_warehouse_location("s3://acme/warehouse")
    .with_policies(std::fs::read_to_string("policies.cedar")?)
    .build()
    .await?;
```

From there, either:

| | What you get | When |
|---|---|---|
| `app.as_principal(p)` | A [`Session`](#a-session) — typed Rust, authorized | Your service holds the catalog itself |
| `app.into_router()` | An `axum::Router` | You are serving the Iceberg REST API |

Both are the **same operations over the same authorization guard**, not two
implementations.

**Cedar decides from the first line.** Without `with_policies` the shipped
policy set applies: `admin`, `writer` and `reader` within the caller's own
tenant, and nothing for anyone else. For a test that wants no policy at all, say
so with `.with_open_access()`; `build()` refuses it beside policies, keys or an
authenticator.

### Shutting down

```rust
app.shutdown().await;
```

This waits for changes still being applied, delivers queued events, flushes the
audit trail and closes the catalog, so the redb file can be opened again by the
next process or the next test. It is bounded, covers every clone of the `App`,
and may be called twice. A catalog call made afterwards is an error.

**Dropping the `App` is not enough.** A router, a session and every open
connection hold a clone, and the file stays locked until the last one is gone.
`Drop` cannot wait, so give your own type a `close` that awaits `shutdown`.

### When a catalog does not open

`build()` tells apart what a host does next:

```rust
match App::builder()/* … */.build().await {
    Ok(app) => app,
    // Another process has it open. Waiting helps.
    Err(AppError::CatalogInUse(why)) => return Err(retry_later(why)),
    // Another version's layout, damage, or not a catalog. Waiting does not.
    Err(AppError::CatalogUnreadable(why)) => return Err(ask_the_operator(why)),
    // Everything else, a missing permission or a failing disk included. It says
    // nothing about the content: never replace the file because of it.
    Err(e) => return Err(e.into()),
}
```

The first is `503` and the second `500` when a request meets them over HTTP.

A first start may be interrupted at any moment: the catalog file appears under
its name only once it is complete.

---

## A session

A session binds a principal, already authenticated by your identity system, to
the catalog.

```rust
use iceberg::{NamespaceIdent, TableIdent};
use rustberg::auth::Principal;

let principal = Principal::embedded("svc-etl", "acme")
    .with_role("writer")
    .build();

let session = app.as_principal(principal);

let events = TableIdent::new(
    NamespaceIdent::from_vec(vec!["analytics".into(), "web".into()])?,
    "events".into(),
);

let table = session.load_table(&events).await?;
let tables = session.list_tables(events.namespace()).await?;
```

### Namespaces

```rust
let web = NamespaceIdent::from_vec(vec!["analytics".into(), "web".into()])?;

session.create_namespace(&web, HashMap::new()).await?;
let namespaces = session.list_namespaces(None).await?;
```

The caller's tenant owns a top-level namespace it creates. A nested one belongs
to its parent's owner, who therefore decides whether it may be created.

### Creating, staging and committing tables

| Method | Does |
|---|---|
| `create_table` | Creates a table |
| `stage_table` | Prepares one and stores nothing; a commit creates it |
| `commit_table` | One table, compare-and-swap |
| `commit_transaction` | Several tables: all advance or none does |
| `register_table` | Adopts an existing metadata file |
| `unregister_table` | Forgets a table and returns it, last commit included; files stay |
| `drop_table`, `rename_table` | As over HTTP |

`commit_transaction` creates staged tables as well as updating existing ones, so
several new tables can appear together, already holding data:

```rust
let orders = session.stage_table(&web, orders_creation).await?;
let items  = session.stage_table(&web, items_creation).await?;

// … write the data files …

session
    .commit_transaction(vec![
        TableCommit::create(&orders, order_updates),
        TableCommit::create(&items, item_updates),
    ])
    .await?;
```

### Views, including writing them

Create, load, commit and drop:

```rust
let summary = TableIdent::new(
    NamespaceIdent::from_vec(vec!["analytics".into()])?,
    "summary".into(),
);

let (location, metadata) = session.load_view(&summary).await?;

// Edit the metadata directly — in-process there is no wire format of updates to
// apply, so the host holds a `ViewMetadata` and changes it.
let edited = metadata
    .into_builder()
    .set_properties(std::collections::HashMap::from([
        ("comment".to_string(), "nightly rollup".to_string()),
    ]))?
    .build()?
    .metadata;

session.commit_view(&summary, &location, edited).await?;
```

`commit_view` takes the `location` that `load_view` returned as its
compare-and-swap witness. A stale location answers `409`; reload and re-apply.

### Authentication is yours

Rustberg does not authenticate an in-process caller; your host already has.

`app.into_router()` installs an authenticator for **every mechanism you
configure**, tried in order:

- `with_jwt_config`: OIDC
- `with_api_keys`: API keys
- `with_authenticator`: your own

Configuring nothing leaves every caller anonymous, which the shipped policies
refuse, and logs a warning when the router is built.
A configured mechanism that cannot be built (e.g. OIDC without an audience) fails
`build()`.

`tenant` is the **caller's** tenant, never the resource's. Every policy compares
a resource's recorded owner against it, so a wrong value grants cross-tenant
access.

Roles become Cedar groups: `.with_role("writer")` makes
`principal in Rustberg::Group::"writer"` match.

### Policies that read the request context

A policy conditioned on `context.source_ip` **fails closed** in-process (there is
no connection). To let policy see a remote caller's address, forward it:

```rust
let session = app
    .as_principal(principal)
    .with_request_context(RequestContext::from_ip(caller_ip));
```

`context.purpose` comes from the principal
(`Principal::embedded(…).with_purposes(["etl"])`). One purpose is used as it is.
With several, set `purpose` on the request context to the one this work is for;
without it every call of the session is `403`.

---

## What a session enforces

Everything the endpoint of the same name enforces:

- **Ownership resolution**: the tenant that owns the namespace decides, never
  the caller's claim.
- **The `404` rule**: a resource you cannot see is "not found", whether or not
  it exists. A `403` only tells you something you already knew.
- **Listing filters**: `list_namespaces`, `list_tables` and `list_views` return
  the subset you may read, filtered before the page is cut.
- **Location confinement**: a `location` passed to `create_table`, or a committed
  `set-location`, is confined to the prefix the table's name puts it in.
- **Cross-tenant rename refusal**: a rename cannot move data between tenants.
- **Audit**: every decision is recorded, permit and deny alike; a mutation whose
  record cannot be written fails.

### Listings

`list_namespaces`, `list_tables` and `list_views` return **everything** you may
read, or an error above 100,000 entries. They never return part of a listing
without saying so.

For larger listings, or to show one page at a time, each has a `_page` form. A
page carries the request for the next one:

```rust
let mut next = Some(PageRequest::first(1000));
while let Some(request) = next {
    let page = session.list_tables_page(&namespace, request).await?;
    for ident in &page.items { /* … */ }
    next = page.next;
}
```

A short or empty page is not the end: policy may have hidden the rest of it. The
end is `next` being `None`.

---

## What a session deliberately does not do

Four HTTP-only features are absent:

| | Why |
|---|---|
| Idempotency keys | They exist because HTTP retries. A function call does not. |
| Conditional loading (`If-None-Match`) | A wire optimisation. |
| Delegation negotiation | `X-Iceberg-Access-Delegation` is a request header. |
| Storage access | An in-process host reads its own storage; there is nothing to vend or sign. |

### Restrictions are reported, not enforced

Over HTTP, a table under a `@row_filter` or `@column_mask` is refused storage
access ([why](@/docs/authorization.md#what-an-annotation-actually-does)). In-process **there is no credential
to withhold**: your host already has its storage access.

The restriction is therefore *reported*, not enforced. A host that reads table
files directly must check it; `row_filters` are Iceberg predicates a host
planning its own scan can conjoin:

```rust
let obligations = session.obligations_for(&events).await?;
if !obligations.is_empty() {
    // Policy attaches a row filter or column mask to this table. Rustberg
    // cannot enforce it here — refuse, or apply it yourself. Each filter is an
    // Iceberg predicate, and they compose as a disjunction.
    for filter in &obligations.row_filters {
        // `serde_json::Value`, in the same grammar `planTableScan` reads.
    }
    return Err(/* … */);
}
```

---

## Serving HTTP as well

Both surfaces can run at once, sharing one catalog, policy set and audit stream:

```rust
let session = app.as_principal(principal);       // in-process work
let router  = app.clone().into_router();          // and the REST API
```

By default the router limits only repeated failed logins. Request quotas are the
host's choice, with `with_rate_limit_config`.

---

## Testing against it

No port and no process: call the router directly with
[`tower::ServiceExt::oneshot`](https://docs.rs/tower/latest/tower/trait.ServiceExt.html).
Test a refusal as well as a success, since a policy that permits everything
passes every other test.

```rust
use tower::ServiceExt;

let (key, secret) = ApiKeyBuilder::new("analyst", "acme").with_role("reader").build();
let app = App::builder()
    .with_catalog_url("memory://")
    .with_warehouse_location("memory://warehouse")
    .with_api_keys([key])
    .build()
    .await?;

let request = Request::post("/v1/namespaces")
    .header("X-API-Key", &*secret)
    .header("Content-Type", "application/json")
    .body(Body::from(r#"{"namespace":["analytics"]}"#))?;

let response = app.clone().into_router().oneshot(request).await?;
assert_eq!(response.status(), StatusCode::FORBIDDEN);

app.shutdown().await;
```

---

## Next Steps

- [Authorization](@/docs/authorization.md) - the policies a session evaluates
- [Federation](@/docs/federation.md) - mounting several catalogs
- [Security](@/docs/security.md) - what is enforced, and where enforcement stops
- [API Reference](@/docs/api.md) - the HTTP surface

+++
title = "Documentation"
description = "How Rustberg authenticates callers, authorizes every operation against Cedar policy, federates catalogs, vends storage credentials, and records what it decided."
sort_by = "weight"
template = "docs-section.html"
page_template = "docs-page.html"
+++

Rustberg is one authenticated, policy-controlled Apache Iceberg REST endpoint in
front of every catalog you own — a single Rust binary, and an embeddable crate.

- **Try it:** [Getting started](@/docs/getting-started.md). One command brings up
  a catalog, mints an admin key and prints the `curl` that uses it.
- **Evaluate it:** [Architecture](@/docs/architecture.md) for how a request is
  decided, then [Security](@/docs/security.md) for what is enforced and where
  enforcement stops.

## Status

**Pre-1.0.** What that means for you:

| | |
|---|---|
| **Releases** | A minor release may break the API or configuration; [`CHANGELOG.md`](https://github.com/hupe1980/rustberg/blob/main/CHANGELOG.md) names every break and what to change. Only the [latest release](https://github.com/hupe1980/rustberg/releases/latest) receives security fixes ([`SECURITY.md`](https://github.com/hupe1980/rustberg/blob/main/SECURITY.md)). |
| **Conformance** | Apache's REST Compatibility Kit runs against both catalog backends on every change, with two named exclusions; PyIceberg, DuckDB and Trino suites run beside it. |
| **Table formats** | v1, v2 and v3 are served. New tables default to v2 until Trino reads v3. |
| **Enforcement** | Every request is decided by Cedar. How strongly a restriction holds is reported on each response that carries one — see [Security](@/docs/security.md#threat-model) for where enforcement stops. |
| **Not built** | Asynchronous and incremental scan planning (`501`), table maintenance (an external job), Glue, Hive Metastore and S3 Tables mounts. See [known limitations](@/docs/api.md#known-limitations). |

+++
title = "Getting started"
description = "Watch Rustberg enforce a row filter in five minutes, then install it, start an Apache Iceberg REST catalog with one command and connect an engine."
weight = 1

[extra]
seo_title = "Get started: an Iceberg REST catalog in one command"
+++
Start by watching what Rustberg is for. Then install it, start a catalog with one
command, and connect an engine.

## See it enforce, in five minutes

From a checkout, with Docker and nothing else:

```bash
git clone https://github.com/hupe1980/rustberg && cd rustberg
docker compose --profile demo run --build --rm demo
```

Two people read one table. **alice** administers it; **bob** is an analyst whose
policy limits him to EU orders and masks `email`. The narrator asserts every
line it prints — a claim that stops being true fails the run, and CI runs the
same script:

```text
3 · bob, an analyst, loads the same table
  ✓ bob gets no storage credential and no signer
  ✓ the response carries his row filter (region = 'EU')
  ✓ and his column mask (email)
  ✓ he must plan through the catalog
  ✓ Rustberg-Enforcement: cooperative;masked
4 · bob plans a scan
  ✓ it names 1 file(s), all region=EU
  ✓ each one a pre-signed URL
  ✓ the file holds email unmasked
5 · bob asks the catalog to sign a read of a US file
  ✓ refused (403)
6 · alice asks what bob sees, and what a change would do, before making it
  ✓ it says who would lose Read on which table
  ✓ bob may not see the rules at all
7 · the audit trail says what happened, and which rule did it
  ✓ files=1, enforcement=cooperative
  ✓ bob's read was decided by policy1 — the analyst rule
```

The **row filter** is architectural: `region` is an identity partition, so bob is
handed no file holding a US row. The **mask** is cooperative: the file he
downloads holds `email`, and only an engine applying `read-restrictions` masks
it, which is what the header says. The run ends by printing both API keys: open
`http://localhost:8000/ui/`, sign in as each, and try **View as…** and a policy
edit's **Review**. The catalog keeps running after the narration; stop it with
`docker compose --profile demo down -v`. The demo's files are in
`examples/demo/`.

## Install

### Homebrew

```bash
brew install hupe1980/tap/rustberg
```

macOS on Apple Silicon and Linux (x86_64, arm64). `brew upgrade rustberg` moves
to a new release.

### Pre-built binary

Releases carry one archive per platform, each holding a single executable.

```bash
# Pick one: linux-x86_64, linux-aarch64, darwin-aarch64
TARGET=linux-x86_64

curl -L "https://github.com/hupe1980/rustberg/releases/latest/download/rustberg-$TARGET.tar.gz" \
  | tar -xz
mv "rustberg-$TARGET" rustberg
```

- Every release publishes `checksums.txt` (`sha256sum -c checksums.txt`).
- Linux builds are statically linked against musl: no JVM, database or runtime
  to install.
- Releases cover **Linux and macOS**. Elsewhere, including Windows, run the
  container (same static binary; CI starts and probes it on every change).

### Docker

```bash
docker run -d -p 8000:8000 --name rustberg \
  -v rustberg-data:/var/lib/rustberg \
  -e RUSTBERG_INSECURE_HTTP=true ghcr.io/hupe1980/rustberg:latest
docker logs rustberg 2>&1 | grep X-API-Key
```

The image has no certificate, so it refuses to start until you allow plain HTTP
(here) or name one. Its defaults are a file: mount your own over
`/etc/rustberg/config.toml` to replace them.

### Kubernetes

Use the Helm chart: see [Kubernetes](@/docs/kubernetes.md).

### From source

Requires Rust 1.95 or newer, and Node 24 to build the web [console](@/docs/console.md)
(`just ui`; without it the build succeeds and the console explains how).

```bash
git clone https://github.com/hupe1980/rustberg.git
cd rustberg
cargo build --release --all-features
./target/release/rustberg --version
```

## Run it

### 1. Start the server

```bash
./rustberg --dev --insecure-http
```

Authentication is on by default. With no API keys or OIDC configured, Rustberg
mints one admin key at startup and prints it:

```text
WARN rustberg: No API keys or OIDC configured — minted a temporary admin key.
WARN rustberg:
WARN rustberg:     X-API-Key: rb_sOYl2CxcSLwECS2K8Ri8Y14JgqsBpYydrX7hZqVRxrc
WARN rustberg:
WARN rustberg:     curl -H 'X-API-Key: rb_sOYl…' http://localhost:8000/v1/config
WARN rustberg:
WARN rustberg: This key is held in memory only. Restarting mints a new one and
WARN rustberg: invalidates this one.
```

> **The key changes on every restart** (memory only). Configure
> `[[server.auth.api_keys]]` or OIDC before relying on a deployment. See
> [authentication](@/docs/authentication.md).

`--dev` gives an ephemeral catalog in a temp directory and allows plaintext HTTP.
Production mode (the default) requires an explicit `--catalog-url` and refuses
wildcard CORS.

### 2. Check the connection

```bash
export API_KEY=rb_...   # from the startup banner (a shell variable, not one Rustberg reads)

curl -H "X-API-Key: $API_KEY" http://localhost:8000/v1/config
```

```json
{
  "overrides": { "warehouse": "..." },
  "defaults": {},
  "endpoints": ["GET /v1/{prefix}/namespaces", "..."],
  "idempotency-key-lifetime": "PT24H"
}
```

Either header carries the key:

| Header | Use |
|--------|-----|
| `X-API-Key: rb_…` | Explicit; what these examples use |
| `Authorization: Bearer rb_…` | What Iceberg clients send — PyIceberg, Spark and Trino put their `token` property here |

### 3. Create a namespace and a table

```bash
curl -X POST http://localhost:8000/v1/namespaces \
     -H "X-API-Key: $API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"namespace": ["analytics"]}'

curl -X POST http://localhost:8000/v1/namespaces/analytics/tables \
     -H "X-API-Key: $API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"name": "events",
          "schema": {"type": "struct",
                     "fields": [{"id": 1, "name": "id", "type": "long", "required": true}]}}'
```

### 4. Connect a client

```python
from pyiceberg.catalog.rest import RestCatalog

catalog = RestCatalog("rustberg", uri="http://localhost:8000", token="rb_...")
print(catalog.list_namespaces())
```

See [clients](@/docs/clients.md) for Spark, Trino, Flink and DuckDB.

### Check who you are

If a request is unexpectedly refused, check the identity the server sees:

```bash
curl -H "X-API-Key: $API_KEY" http://localhost:8000/auth/context
```

The reported `roles` are the Cedar groups your policies must name:
`Group::"analysts"` matches nothing if the key carries `analyst`.

---

## Production Deployment

### Single-Node (Persistent Storage)

```bash
# Create the catalog directory
mkdir -p /var/lib/rustberg/data

# Start with the embedded redb catalog
./rustberg \
    --catalog-url file:///var/lib/rustberg/data \
    --warehouse s3://my-bucket/warehouse \
    --tls-cert /etc/rustberg/tls/cert.pem \
    --tls-key /etc/rustberg/tls/key.pem

# Or use a config file
./rustberg --config /etc/rustberg/config.toml
```

Without `--catalog-url` and `--warehouse` (or `[storage]` in a config file) the
server refuses to start; pass `--dev` for ephemeral ones. It also refuses to start
without a certificate, unless `--insecure-http` says that a proxy in front
terminates TLS.

### Several replicas

Point `--catalog-url` at Postgres (`postgres://…`) and run as many as you like.
On Kubernetes the [Helm chart](@/docs/kubernetes.md) does this.

---

## Configuration

### Environment variables

Every CLI flag has one ([full list](@/docs/configuration.md#environment-variables)).
A first deployment needs these:

| Variable | Description | Default |
|----------|-------------|---------|
| `RUSTBERG_HOST` | Bind address | `0.0.0.0` |
| `RUSTBERG_PORT` | Listen port | `8000` |
| `RUSTBERG_CATALOG_URL` | Catalog: `file:///path`, `postgres://…` or `memory://` | none — required outside `--dev` |
| `RUSTBERG_WAREHOUSE` | Warehouse root | none — required outside `--dev` |
| `RUSTBERG_TLS_CERT`, `RUSTBERG_TLS_KEY` | Certificate and key, PEM | none |
| `RUSTBERG_INSECURE_HTTP` | Serve without a certificate | `false` |
| `RUST_LOG` | Log verbosity | `info` |
| `RUSTBERG_DEV` | Development mode | `false` |
| `RUSTBERG_NO_AUTH` | Disable authentication — development only | `false` |

### TOML Configuration

```toml
# /etc/rustberg/config.toml

[server]
host = "0.0.0.0"
port = 8000

[server.cors]
allowed_origins = ["https://analytics.example.com"]

[[server.auth.api_keys]]
name    = "spark-etl"
tenant  = "acme"
roles   = ["writer"]
key_env = "RUSTBERG_KEY_SPARK"

[storage]
# A local file for the catalog; the bucket is the warehouse, not the catalog.
catalog_url = "file:///var/lib/rustberg/data"
warehouse_location = "s3://my-bucket/warehouse"

[tls]
cert_path = "/etc/rustberg/tls/cert.pem"
key_path  = "/etc/rustberg/tls/key.pem"

[rate_limit]
requests_per_second = 100
burst_size = 200

[logging]
level = "info"
json_format = true
```

---

## Next steps

- [Clients and engines](@/docs/clients.md): PyIceberg, Spark, Trino, Flink, DuckDB
- [Authorization](@/docs/authorization.md): write your first policy
- [Configuration](@/docs/configuration.md): every setting
- [Kubernetes](@/docs/kubernetes.md): several replicas
- [Troubleshooting](@/docs/troubleshooting.md): failures by symptom

+++
title = "Clients and engines"
description = "Working configuration to connect PyIceberg, Spark, Trino, Flink and DuckDB to Rustberg, and what each does with a restricted table."
weight = 12

[extra]
seo_title = "Connect PyIceberg, Spark, Trino, Flink and DuckDB to an Iceberg REST catalog"
+++
Every client needs the server's address and a credential. An API key and a JWT
are passed the same way: as the client's **`token`**.

> **Not `credential`.** That property starts an OAuth2 client-credentials
> exchange against `/v1/oauth/tokens`, which Rustberg answers with `501`: it
> validates tokens and does not issue them.

| Engine | Read | Write | A table restricted for you |
|---|---|---|---|
| PyIceberg | ✅ | ✅ | Reads only the planned files; masks are not applied (0.12) |
| Apache Spark | ✅ | ✅ | `read-restrictions` are not applied |
| Trino | ✅ | ✅ | Unreadable without its own storage role, unfiltered with one |
| DuckDB | ✅ | — | Refused (2.0), because it cannot apply a mask |

The console's **You** page fills in these snippets with your server's address.

## Storage access

A client reads data files itself, so it needs access to the bucket:

- **From the catalog.** With [credential vending](@/docs/configuration.md#credentials)
  configured, the client receives a short-lived credential for each table it
  opens. Java clients ask with
  `header.X-Iceberg-Access-Delegation = vended-credentials`; PyIceberg asks by
  default.
- **Its own.** Configure the client's storage properties as for any other
  catalog. Such a client can read files no matter what the catalog decides; see
  [where enforcement stops](@/docs/security.md#where-enforcement-stops).

## PyIceberg

```python
from pyiceberg.catalog import load_catalog

catalog = load_catalog(
    "rustberg",
    **{
        "uri": "https://rustberg.example.com",
        "token": "rb_...",
    },
)

table = catalog.load_table("analytics.events")
print(table.scan(row_filter="region = 'EU'").to_arrow())
```

Polars, pandas and DuckDB can all read the Arrow table a scan returns.

## Apache Spark

```python
spark = (
    SparkSession.builder
    .config("spark.jars.packages", "org.apache.iceberg:iceberg-spark-runtime-<spark>_<scala>:<iceberg>")
    .config("spark.sql.extensions", "org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions")
    .config("spark.sql.catalog.rustberg", "org.apache.iceberg.spark.SparkCatalog")
    .config("spark.sql.catalog.rustberg.type", "rest")
    .config("spark.sql.catalog.rustberg.uri", "https://rustberg.example.com")
    .config("spark.sql.catalog.rustberg.token", "rb_...")
    .config("spark.sql.catalog.rustberg.header.X-Iceberg-Access-Delegation", "vended-credentials")
    .getOrCreate()
)

spark.sql("CREATE NAMESPACE IF NOT EXISTS rustberg.analytics")
spark.sql("CREATE TABLE rustberg.analytics.events (id BIGINT, ts TIMESTAMP) USING iceberg")
```

`CREATE TABLE AS SELECT` and `REPLACE TABLE AS SELECT` are atomic: the table
appears with its data, and a failed job leaves nothing behind. See
[staged creation](@/docs/api.md#staged-creation-create-table-as-select).

## Trino

```properties
# etc/catalog/rustberg.properties
connector.name=iceberg
iceberg.catalog.type=rest
iceberg.rest-catalog.uri=https://rustberg.example.com
iceberg.rest-catalog.security=OAUTH2
iceberg.rest-catalog.oauth2.token=rb_...
iceberg.rest-catalog.vended-credentials-enabled=true
fs.s3.enabled=true
s3.region=eu-central-1
```

## Apache Flink

```sql
CREATE CATALOG rustberg WITH (
    'type' = 'iceberg',
    'catalog-type' = 'rest',
    'uri' = 'https://rustberg.example.com',
    'token' = 'rb_...'
);
```

Flink uses Iceberg's Java REST client, as Spark does. No Flink suite runs against
Rustberg.

## DuckDB

```sql
INSTALL iceberg; LOAD iceberg;
CREATE SECRET rustberg (TYPE iceberg, TOKEN 'rb_...');
ATTACH 's3://my-bucket/warehouse' AS rustberg (
    TYPE iceberg, SECRET rustberg, ENDPOINT 'https://rustberg.example.com'
);
SELECT count(*) FROM rustberg.analytics.events;
```

`ATTACH` names the server's warehouse. From 2.0, DuckDB fails a read whose load
response carries `read-restrictions` rather than return unfiltered rows.

## Any HTTP client

```bash
curl -H "Authorization: Bearer $API_KEY" https://rustberg.example.com/v1/namespaces
```

The [API reference](@/docs/api.md) lists every endpoint.

## Conformance

PyIceberg, DuckDB and Trino suites run against the built binary on every change.
So does Apache's **REST Compatibility Kit**, on both catalog backends, at the
release `.github/rck.properties` pins (1.12.0); `just rck` runs it locally.

| Flag | Value | Why |
|---|---|---|
| `requires-namespace-create` | `true` | A table is created in a namespace that exists |
| `supports-serverside-retry` | `true` | Mutations honour `Idempotency-Key` |
| `overrides-requested-location` | `false` | A requested location inside the scope is honoured; outside it is refused |
| `supports-names-with-dot` | `true` | The namespace separator on the wire is the unit separator |
| `supports-variant` | `true` | `variant` columns are served |

The kit chooses table locations under `/tmp`, so its server runs with
`location_scope = "warehouse"`. Two tests are excluded by name:

- `testLoadTableWithMissingMetadataFile`: a conditional load is answered `304`
  from the registry pointer, without opening the deleted file.
- `createViewWithCustomMetadataLocation`: `write.metadata.path` never moves the
  catalog's own writes.

## Next steps

- [Authentication](@/docs/authentication.md): API keys and OIDC
- [Troubleshooting](@/docs/troubleshooting.md): failures by symptom

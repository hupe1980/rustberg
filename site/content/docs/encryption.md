+++
title = "Encryption"
description = "What Rustberg encrypts (traffic, with rustls), what it does not, and where encryption of Iceberg tables and columns belongs."
weight = 6

[extra]
seo_title = "Encryption: TLS, object storage and Parquet encryption"
+++
## Scope

Rustberg encrypts one thing:

| What | How |
|------|-----|
| Everything in transit | TLS 1.2 and 1.3, via rustls |

### Why the catalog does not encrypt table metadata

Catalog-side encryption would protect the wrong layer:

- Engines read table metadata files **directly from object storage**, where they
  are plaintext regardless.
- It would not touch data files.

Lakehouse encryption is a **table-level** concern. The Iceberg answer is
[Parquet modular encryption](https://iceberg.apache.org/spec/): per-column keys
held by a KMS and released to authorised readers, protecting the bytes wherever
they are read.

Use object-store encryption (SSE-S3, SSE-KMS, CMEK) for the warehouse at rest,
and table-level encryption where column secrecy matters.

---

## API keys

Nothing to encrypt: API keys are **configuration**, not stored state. Secrets
live in environment variables (or a mounted secret), are hashed at startup, and
only the hash is kept. See [authentication](@/docs/authentication.md).

## TLS

Rustberg is rustls-only: no OpenSSL or native-tls in the dependency tree, in any
feature combination, so the binary cross-compiles statically. `openssl`,
`openssl-sys` and `native-tls` are on `cargo deny`'s ban list, checked in CI with
`--all-features`.

```toml
[tls]
cert_path = "/etc/rustberg/tls/cert.pem"
key_path = "/etc/rustberg/tls/key.pem"
```

- With neither a certificate nor `insecure_http` the server does not start.
  `--dev` generates a self-signed certificate instead.
- Supplying one path without the other is a startup error.
- `insecure_http = true` serves plain HTTP; use it only behind a proxy that
  terminates TLS. Setting it beside a certificate is a startup error.
- A renewed certificate is picked up within a minute, without a restart, so
  certbot and cert-manager need no hook. Files that do not hold a valid pair are
  reported in the log and the current certificate stays.

---

## What protects what

| Threat | Mitigation |
|--------|------------|
| Network eavesdropping | TLS 1.2 and 1.3 |
| Stolen config file | The file holds no secret; keys come from the environment |
| Stolen warehouse objects | Object-store encryption (SSE-KMS/CMEK) — configured on the bucket |
| Unauthorised column access | Parquet modular encryption — a table-level concern |
| Unauthorised catalog access | [Cedar policies](@/docs/authorization.md) |

---

## Next steps

- [Authorization](@/docs/authorization.md) — Cedar policies
- [Security](@/docs/security.md) — enforcement boundaries
- [Configuration](@/docs/configuration.md) — TLS settings

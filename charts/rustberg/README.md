# Rustberg Helm Chart

A Helm chart for [Rustberg](https://github.com/hupe1980/rustberg) — an Apache
Iceberg REST Catalog written in Rust.

## Prerequisites

- Kubernetes 1.25+
- Helm 3.8+
- A PostgreSQL database (see below)

## The catalog backend decides everything else

Rustberg has two catalog backends, and which one you pick determines whether the
deployment can have more than one pod.

| `rustberg.catalog.backend` | Replicas | Needs |
|---|---|---|
| `postgres` *(default)* | any | A database |
| `redb` | exactly 1 | A PersistentVolume |

**redb** is one file with an exclusive lock, so a second pod cannot start, the extra
one of a rolling update included. The chart therefore uses `strategy: Recreate`
with it. **Postgres** keeps the pods stateless: replicas, rolling updates and
autoscaling work normally.

The chart refuses configurations that cannot work, with an error naming the fix,
rather than letting the pod crash-loop: more than one replica on redb, redb
without persistence, postgres without a DSN, no warehouse, more than one replica
without configured credentials, an ingress without `trusted_proxies`, a grace
period shorter than the drain, and any value under `rustberg` it does not read.

## Installation

```bash
git clone https://github.com/hupe1980/rustberg
cd rustberg

kubectl create secret generic rustberg-catalog \
  --from-literal=dsn="postgres://rustberg:secret@postgres:5432/rustberg"

helm install rustberg charts/rustberg \
  --set rustberg.catalog.postgres.existingSecret=rustberg-catalog \
  --set rustberg.warehouse.location=s3://my-bucket/warehouse
```

This runs one replica, which mints an admin key and logs it; `helm install`
prints how to read it. Configure credentials (below) before raising
`replicaCount`: each pod would mint its own key.

> **Note.** The chart is not published to a registry; install it from a clone.

### Where the database comes from

This chart bundles no database. Use a managed instance (RDS, Cloud SQL, Azure
Database) or an operator such as [CloudNativePG](https://cloudnative-pg.io/), which
bring backups and failover, and hand Rustberg the DSN.

Rustberg creates its own tables on first start; there is no migration job.

## Configuration

See [values.yaml](values.yaml) for every parameter.

### Production with S3

```yaml
replicaCount: 3

rustberg:
  catalog:
    backend: postgres
    postgres:
      existingSecret: rustberg-catalog   # key: dsn

  warehouse:
    location: s3://my-iceberg-bucket/warehouse

  storage:
    type: s3          # credentials the server uses to reach the warehouse
    s3:
      region: us-east-1
      existingSecret: aws-credentials

  config: |
    [server]
    # The range the ingress controller's pods run in; required with an ingress.
    trusted_proxies = ["10.0.0.0/8"]
    # Whose administrators may change policy: the tenant their tokens carry.
    tenant_id = "acme"

    [server.auth]
    policy_file = "/config/catalog.cedar"

    [server.auth.jwt]
    issuer    = "https://auth.example.com"
    audiences = ["rustberg"]

  # Mounted at /config/catalog.cedar. It seeds an empty catalog; after that,
  # policy changes through the API or the console.
  policy: |
    permit(principal in Rustberg::Group::"admin", action, resource)
      when { resource.tenant == principal.tenant };

ingress:
  enabled: true
  className: nginx
  hosts:
    - host: iceberg.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: rustberg-tls
      hosts:
        - iceberg.example.com

autoscaling:
  enabled: true
  minReplicas: 2
  maxReplicas: 8

podDisruptionBudget:
  enabled: true
  minAvailable: 2
```

### Production with GCS

```yaml
rustberg:
  catalog:
    backend: postgres
    postgres:
      existingSecret: rustberg-catalog

  warehouse:
    location: gs://my-iceberg-bucket/warehouse

  storage:
    type: gcs
    gcs:
      existingSecret: gcp-credentials   # key: credentials.json
```

Prefer Workload Identity to a key: leave `existingSecret` out and annotate the
service account instead.

```yaml
serviceAccount:
  annotations:
    iam.gke.io/gcp-service-account: rustberg@my-project.iam.gserviceaccount.com
```

### Single node with the embedded catalog

```yaml
replicaCount: 1

rustberg:
  catalog:
    backend: redb
    path: /data/catalog
  warehouse:
    location: s3://my-bucket/warehouse

persistence:
  enabled: true       # required: the catalog is a file on this volume
  size: 10Gi
```

### API keys

A key's secret stays in a Kubernetes Secret; the config names the variable that
carries it. See
[authentication](https://hupe1980.github.io/rustberg/docs/authentication/).

```yaml
rustberg:
  config: |
    [[server.auth.api_keys]]
    name    = "spark"
    tenant  = "acme"
    roles   = ["writer"]
    key_env = "RUSTBERG_KEY_SPARK"

  extraEnv:
    - name: RUSTBERG_KEY_SPARK
      valueFrom:
        secretKeyRef:
          name: rustberg-api-keys
          key: spark
```

### TLS in the pod

By default the pod serves plain HTTP, for an ingress that terminates TLS in
front. To terminate it in the pod, name a `kubernetes.io/tls` Secret; the probes
and the `ServiceMonitor` then use HTTPS too.

```yaml
rustberg:
  server:
    tls:
      enabled: true
      certSecretName: rustberg-tls
```

## Monitoring

```yaml
serviceMonitor:
  enabled: true
  interval: 30s
```

## Network policies

```yaml
networkPolicy:
  enabled: true
  ingress:
    from:
      - namespaceSelector:
          matchLabels:
            name: data-platform
```

DNS, port 443 and the Postgres port are open for egress. List anything else,
such as an S3 store on port 9000, under `networkPolicy.egress.to`.

## Upgrading

```bash
helm upgrade rustberg charts/rustberg -f values.yaml
```

With the Postgres backend this is an ordinary rolling update. With redb it is a
`Recreate`, so expect a few seconds of downtime.

A pod leaving rotation keeps serving for `shutdown.drainDelaySeconds` after
`SIGTERM`, until every ingress has learned of it.
`shutdown.terminationGracePeriodSeconds` must be at least that delay plus 60.

## Uninstalling

```bash
helm uninstall rustberg
```

The catalog database is not touched. With redb, the PersistentVolumeClaim
survives per your reclaim policy.

## License

Dual-licensed under [Apache 2.0](../../LICENSE-APACHE) or
[MIT](../../LICENSE-MIT), at your option.

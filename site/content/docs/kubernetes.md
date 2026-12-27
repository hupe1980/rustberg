+++
title = "Kubernetes"
description = "Deploy the Rustberg Iceberg catalog on Kubernetes with Helm: Postgres, workload identity on EKS, GKE and AKS, rolling updates and monitoring."
weight = 11

[extra]
seo_title = "Run an Iceberg REST catalog on Kubernetes with Helm"
+++
The Helm chart is the supported way to run Rustberg on Kubernetes. With the
Postgres catalog the pods hold no state: every replica serves reads and accepts
writes, conflicts are settled by the database, and there is no leader to elect.

The embedded redb catalog is one file with an exclusive lock, so it allows one
replica only. The chart defaults to Postgres.

## Install

You need a Postgres database (managed, or an operator such as
[CloudNativePG](https://cloudnative-pg.io/); the chart bundles none) and a
bucket. The chart is not published to a registry, so install it from a clone.

```bash
git clone https://github.com/hupe1980/rustberg && cd rustberg

kubectl create namespace rustberg
kubectl create secret generic rustberg-catalog -n rustberg \
  --from-literal=dsn="postgres://rustberg:secret@postgres.internal:5432/rustberg"

helm install rustberg charts/rustberg -n rustberg \
  --set rustberg.catalog.postgres.existingSecret=rustberg-catalog \
  --set rustberg.warehouse.location=s3://my-bucket/warehouse
```

This starts one replica. With no credentials configured it mints an admin key
and logs it, which is enough to try it and not enough to keep: the key is gone
after a restart.

## A production deployment

Several replicas need credentials every pod agrees on, so the chart refuses more
than one until `rustberg.config` has them.

```yaml
# values.yaml
replicaCount: 3

rustberg:
  catalog:
    postgres:
      existingSecret: rustberg-catalog   # key: dsn

  warehouse:
    location: s3://my-bucket/warehouse

  config: |
    [server]
    # The pod range the ingress runs in; the chart requires it with an ingress.
    # Without it every client has the ingress's address: one rate limit, one lockout.
    trusted_proxies = ["10.0.0.0/8"]
    # Whose administrators may change policy: the tenant their credentials carry.
    tenant_id = "acme"

    [server.auth]
    policy_file = "/config/catalog.cedar"

    [server.auth.jwt]
    issuer    = "https://auth.example.com"
    audiences = ["rustberg"]

    [[server.auth.api_keys]]
    name    = "spark-etl"
    tenant  = "acme"
    roles   = ["writer"]
    key_env = "RUSTBERG_KEY_SPARK"

    [logging]
    json_format = true

  # The policy an empty catalog starts with. Change it later in the console or
  # through the API; editing it here has no effect on a running catalog.
  policy: |
    permit(principal in Rustberg::Group::"admin", action, resource)
      when { resource.tenant == principal.tenant };

    // It replaces the built-in set, so the pipeline's role is granted here too.
    permit(
      principal in Rustberg::Group::"writer",
      action in [
        Rustberg::Action::"Read", Rustberg::Action::"List",
        Rustberg::Action::"Create", Rustberg::Action::"Update"
      ],
      resource
    ) when { resource.tenant == principal.tenant };

  extraEnv:
    - name: RUSTBERG_KEY_SPARK
      valueFrom:
        secretKeyRef:
          name: rustberg-api-keys
          key: spark

ingress:
  enabled: true
  className: nginx
  hosts:
    - host: iceberg.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: iceberg-example-com
      hosts:
        - iceberg.example.com

podDisruptionBudget:
  enabled: true
  minAvailable: 2

serviceMonitor:
  enabled: true
```

```bash
helm upgrade --install rustberg charts/rustberg -n rustberg -f values.yaml
```

- The pod serves plain HTTP and the ingress terminates TLS. To terminate it in
  the pod, set `rustberg.server.tls.enabled` and `certSecretName`.
- A value under `rustberg` that the chart does not know is an error, and so is a
  combination that cannot start.
- `autoscaling.enabled` replaces `replicaCount`. It needs credentials for the
  same reason.

Every value is described in
[values.yaml](https://github.com/hupe1980/rustberg/blob/main/charts/rustberg/values.yaml);
the [chart's README](https://github.com/hupe1980/rustberg/tree/main/charts/rustberg)
covers redb, static storage keys and network policies.

## Storage access without keys

The pod reads and writes table metadata, so it needs access to the bucket.
Prefer the cloud's workload identity to a static key.

**EKS.** Annotate the service account with a role that may read, write, delete
and list the warehouse prefix:

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/rustberg
rustberg:
  extraEnv:
    - name: AWS_REGION
      value: us-east-1
```

**GKE.** Bind the Google service account to `rustberg/rustberg` with
`roles/iam.workloadIdentityUser`, and give it object access to the bucket:

```yaml
serviceAccount:
  annotations:
    iam.gke.io/gcp-service-account: rustberg@my-project.iam.gserviceaccount.com
```

**AKS.** Federate the managed identity with
`system:serviceaccount:rustberg:rustberg`. The label belongs on the pod:

```yaml
serviceAccount:
  annotations:
    azure.workload.identity/client-id: "<client-id>"
podLabels:
  azure.workload.identity/use: "true"
```

### Credentials for clients

That identity is the *server's*. To hand clients short-lived credentials scoped
to one table, add a role the pod may assume. It needs the whole warehouse, each
credential is narrowed to its table, and its trust policy must allow the pod's
role:

```yaml
rustberg:
  config: |
    [credentials]
    provider = "aws"

    [credentials.aws]
    region           = "us-east-1"
    role_arn         = "arn:aws:iam::123456789012:role/rustberg-vending"
    duration_seconds = 3600
```

A section that cannot work, such as a missing role, stops the pod at startup.
See [credential vending](@/docs/security.md#credential-vending).

## Rolling updates without dropped requests

Kubernetes sends `SIGTERM` *while* it removes the pod from the Service, and
ingress controllers learn of the removal later. Rustberg therefore keeps serving
for `shutdown.drainDelaySeconds` (5) after the signal, then finishes requests in
flight for up to 30 seconds and closes the catalog.
`shutdown.terminationGracePeriodSeconds` (75) has to cover all of it; the chart
refuses less than the delay plus 60. There is no `preStop` hook: the image has no
shell to run one.

## Monitoring

`GET /metrics` needs no credential and says nothing about the catalog's
contents. `serviceMonitor.enabled` has the Prometheus Operator scrape it.

| Metric | Type | Labels |
|---|---|---|
| `rustberg_info` | gauge | `version` |
| `rustberg_requests_total` | counter | `method`, `route`, `status` |
| `rustberg_request_duration_seconds` | histogram | `method`, `route` |
| `rustberg_catalog_operations_total` | counter | `operation`, `result` |
| `rustberg_audit_records_lost_total` | counter | |
| `rustberg_events_dropped_total` | counter | |

Alert on any increase of `rustberg_audit_records_lost_total`: the audit trail has
a gap, and by default mutations are being refused.

`route` is the template, such as `/v1/namespaces/{namespace}/tables`. Queries to
start a dashboard from:

```promql
# 95th percentile latency by route
histogram_quantile(0.95, sum by (le, route) (rate(rustberg_request_duration_seconds_bucket[5m])))

# Refused credentials, callers over their rate limit, commits that lost a race
sum(rate(rustberg_requests_total{status="401"}[5m]))
sum(rate(rustberg_requests_total{status="429"}[5m]))
sum(rate(rustberg_requests_total{status="409"}[5m]))
```

## When a pod does not start or become ready

```bash
kubectl describe pod -n rustberg -l app.kubernetes.io/name=rustberg
kubectl logs -n rustberg -l app.kubernetes.io/name=rustberg --tail=100

# /ready names the component that is not usable: the catalog or the storage.
kubectl port-forward -n rustberg service/rustberg 8000:8000 &
curl -s localhost:8000/ready
```

The image has no shell, `curl` or `aws`. To test storage access, run a throwaway
pod under the same service account, which is what carries the identity:

```bash
kubectl run s3-probe -n rustberg --rm -it --restart=Never \
  --image=amazon/aws-cli \
  --overrides='{"spec":{"serviceAccountName":"rustberg"}}' \
  -- s3 ls s3://my-bucket/warehouse/
```

If that is refused, the IAM policy is wrong. If it works and Rustberg still
reports storage as not ready, its configuration is.

## Next steps

- [Storage](@/docs/storage.md): catalog and warehouse backends
- [Authentication](@/docs/authentication.md): API keys and OIDC
- [Authorization](@/docs/authorization.md): writing and changing policy
- [Configuration](@/docs/configuration.md): every setting

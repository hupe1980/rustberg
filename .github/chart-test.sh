#!/usr/bin/env bash
# What the Helm chart renders, and what it refuses to. Needs only `helm`.
#
# The arguments are asserted, not just the kinds of object: a chart that renders
# a Deployment whose server cannot start is the failure worth catching.
set -euo pipefail

cd "$(dirname "$0")/.."
chart=charts/rustberg
values=$(mktemp -d)
trap 'rm -rf "$values"' EXIT
failed=0

fail() { echo "FAIL  $1" >&2; failed=1; }

# render <name> <helm arguments…>: leaves the manifests in $out.
out=
render() {
    local name=$1; shift
    if ! out=$(helm template rustberg "$chart" "$@" 2>&1); then
        fail "$name does not render: $out"
        out=
        return
    fi
    echo "rendered      $name"
}
# The needle may span lines; leading spaces are ignored on both sides.
squash() { sed -E 's/^[[:space:]]+//'; }
has() { [[ "$(squash <<<"$out")" == *"$(squash <<<"$1")"* ]] || fail "expected in the manifests: $1"; }
hasnt() { [[ "$(squash <<<"$out")" != *"$(squash <<<"$1")"* ]] || fail "not expected in the manifests: $1"; }
arg() { has "$(printf -- '- "%s"\n- "%s"' "$1" "$2")"; }

# refuses <name> <part of the reason> <helm arguments…>
refuses() {
    local name=$1 reason=$2; shift 2
    local answer
    if answer=$(helm template rustberg "$chart" "$@" 2>&1); then
        fail "rendered $name, which cannot work"
    elif [[ "$answer" != *"$reason"* ]]; then
        fail "refused $name for another reason: $answer"
    fi
    echo "refused       $name"
}

postgres=(--set rustberg.catalog.postgres.existingSecret=rustberg-catalog)
redb=(--set rustberg.catalog.backend=redb --set persistence.enabled=true)
warehouse=(--set rustberg.warehouse.location=s3://bucket/warehouse)

cat >"$values/keys.yaml" <<'YAML'
rustberg:
  config: |
    [server.auth]
    policy_file = "/config/catalog.cedar"

    [[server.auth.api_keys]]
    name    = "spark"
    tenant  = "acme"
    roles   = ["writer"]
    key_env = "RUSTBERG_KEY_SPARK"
  policy: |
    permit(principal, action, resource);
YAML
keys=(-f "$values/keys.yaml")

helm lint "$chart" "${postgres[@]}" "${warehouse[@]}"

render "postgres, the default" "${postgres[@]}" "${warehouse[@]}"
for kind in Deployment Service ServiceAccount; do has "kind: $kind"; done
has "replicas: 1"
arg --warehouse s3://bucket/warehouse
arg --port 8000
has '- "--insecure-http"'
hasnt '--tls-cert'
hasnt '--catalog-url'
hasnt 'scheme: HTTPS'
has $'name: RUSTBERG_CATALOG_URL\nvalueFrom:\nsecretKeyRef:\nname: rustberg-catalog\nkey: dsn'

render "redb" "${redb[@]}" "${warehouse[@]}"
arg --catalog-url file:///data/catalog
has "type: Recreate"
has "kind: PersistentVolumeClaim"

render "a pod that terminates TLS" "${postgres[@]}" "${warehouse[@]}" \
    --set rustberg.server.tls.enabled=true --set rustberg.server.tls.certSecretName=rustberg-tls \
    --set serviceMonitor.enabled=true
arg --tls-cert /certs/tls.crt
arg --tls-key /certs/tls.key
hasnt '--insecure-http'
has 'secretName: rustberg-tls'
[[ $(grep -c 'scheme: HTTPS' <<<"$out") == 2 ]] || fail "both probes must use HTTPS"
has 'scheme: https'

render "replicas with keys and a policy" "${postgres[@]}" "${warehouse[@]}" "${keys[@]}" \
    --set replicaCount=3
has "replicas: 3"
arg --config /config/rustberg.toml
has $'catalog.cedar: |\npermit(principal, action, resource);'

cat >"$values/warehouse.yaml" <<'YAML'
rustberg:
  config: |
    [storage]
    warehouse_location = "s3://from-config/warehouse"
YAML
render "a warehouse named in the config" "${postgres[@]}" -f "$values/warehouse.yaml"
hasnt '--warehouse'

render "S3 credentials" "${postgres[@]}" "${warehouse[@]}" \
    --set rustberg.storage.type=s3 --set rustberg.storage.s3.existingSecret=aws
has $'name: AWS_ACCESS_KEY_ID\nvalueFrom:\nsecretKeyRef:\nname: aws\nkey: access-key-id'

render "GCS credentials" "${postgres[@]}" --set rustberg.warehouse.location=gs://bucket/warehouse \
    --set rustberg.storage.type=gcs --set rustberg.storage.gcs.existingSecret=gcp \
    --set rustberg.storage.gcs.existingSecretKey=key.json
has 'value: /gcp/key.json'
has 'secretName: gcp'

render "a disruption budget by maxUnavailable" "${postgres[@]}" "${warehouse[@]}" \
    --set podDisruptionBudget.enabled=true --set podDisruptionBudget.maxUnavailable=1
has 'maxUnavailable: 1'
hasnt 'minAvailable'

render "a network policy with a peer" "${postgres[@]}" "${warehouse[@]}" \
    --set networkPolicy.enabled=true --set 'networkPolicy.egress.to[0].ipBlock.cidr=10.0.0.0/8'
has $'- to:\n- ipBlock:\ncidr: 10.0.0.0/8'

# Every values example in the chart's own documentation renders.
n=0
for doc in "$chart/README.md" site/content/docs/kubernetes.md; do
    while IFS= read -r block; do
        n=$((n + 1))
        render "example $n, from $doc" "${postgres[@]}" "${warehouse[@]}" -f "$block"
    done < <(awk -v dir="$values" '
        /^```yaml/ { file = sprintf("%s/doc-%d-%d.yaml", dir, seed, ++i); inside = 1; printf "" > file; next }
        /^```/ { if (inside) { close(file); print file }; inside = 0; next }
        inside { print > file }' seed="$n" "$doc")
done
[[ $n -ge 5 ]] || fail "found only $n documented examples"

refuses "postgres without a database" "needs a database" "${warehouse[@]}"
refuses "no warehouse" "No warehouse" "${postgres[@]}"
refuses "redb with two replicas" "exclusive lock" "${redb[@]}" "${warehouse[@]}" --set replicaCount=2
refuses "redb without persistence" "persistence.enabled" \
    "${warehouse[@]}" --set rustberg.catalog.backend=redb
refuses "replicas that each mint a key" "mints its own admin key" \
    "${postgres[@]}" "${warehouse[@]}" --set replicaCount=2
refuses "autoscaling without credentials" "mints its own admin key" \
    "${postgres[@]}" "${warehouse[@]}" --set autoscaling.enabled=true
refuses "an ingress nobody is told to trust" "trusted_proxies" \
    "${postgres[@]}" "${warehouse[@]}" --set ingress.enabled=true
refuses "a grace period the drain outlasts" "terminationGracePeriodSeconds" \
    "${postgres[@]}" "${warehouse[@]}" --set shutdown.drainDelaySeconds=60
refuses "TLS without a certificate" "certSecretName" \
    "${postgres[@]}" "${warehouse[@]}" --set rustberg.server.tls.enabled=true
refuses "a policy the config does not name" "policy_file" \
    "${postgres[@]}" "${warehouse[@]}" --set-string 'rustberg.policy=permit(principal\, action\, resource);'
refuses "a value nothing reads" "auth" \
    "${postgres[@]}" "${warehouse[@]}" --set rustberg.auth.enabled=true

[[ $failed == 0 ]] && echo "the chart is sound"
exit "$failed"

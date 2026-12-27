#!/usr/bin/env bash
# The container image starts, reports healthy and serves; refuses to start when
# nobody chose between TLS and plain HTTP; and lets a mounted configuration file
# win over its own defaults. Usage: image-test.sh <image>
set -euo pipefail

image=$1
name=rustberg-image-test
config=$(mktemp -d)
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$config"' EXIT

# start <port> <docker arguments…>: runs the image and waits for its own
# HEALTHCHECK, which tests the probe as well as the server.
start() {
    local port=$1 state; shift
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" -p "127.0.0.1:18000:$port" \
        -e RUSTBERG_INSECURE_HTTP=true "$@" "$image" >/dev/null
    for _ in $(seq 1 30); do
        state=$(docker inspect -f '{{.State.Health.Status}}' "$name")
        [[ "$state" == starting ]] || break
        sleep 2
    done
    if [[ "$state" != healthy ]]; then
        docker logs "$name"
        echo "FAIL  the container is $state" >&2
        exit 1
    fi
    # Authentication is on by default, so 401 proves the router is serving; a
    # refused connection or a 500 would not.
    code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18000/v1/config)
    [[ "$code" == 401 ]] || { echo "FAIL  /v1/config answered $code" >&2; exit 1; }
}

docker run --rm "$image" --version
# Policy is decided on the program's own thread here, whose stack a musl build
# has to be told; requests run on others and would not show it.
docker run --rm "$image" bench --iterations 5

start 8000
echo "ok    healthy and serving with its defaults"

# Its own port, so a default that outranked the file would be unreachable.
cat >"$config/config.toml" <<'TOML'
[server]
port = 9123

[storage]
catalog_url        = "file:///var/lib/rustberg/data"
warehouse_location = "file:///var/lib/rustberg/warehouse"
TOML
chmod 755 "$config"
start 9123 -v "$config/config.toml:/etc/rustberg/config.toml:ro"
echo "ok    a mounted configuration file wins"

docker rm -f "$name" >/dev/null
docker run -d --name "$name" "$image" >/dev/null
for _ in $(seq 1 10); do
    [[ $(docker inspect -f '{{.State.Running}}' "$name") == true ]] || break
    sleep 1
done
if [[ $(docker inspect -f '{{.State.Running}}' "$name") == true ]]; then
    echo "FAIL  started without a certificate and without RUSTBERG_INSECURE_HTTP" >&2
    exit 1
fi
echo "ok    refuses to start until TLS or plain HTTP is chosen"

#!/usr/bin/env bash
# Tests a built image: it starts, runs as 65532:65532, and with the hardened
# options (read-only root, no capabilities, no new privileges) becomes
# healthy by its own HEALTHCHECK and answers 401 on /mcp without a token.
#   contrib/container-test.sh arcane-mcp:test
set -euo pipefail

image="${1:?usage: container-test.sh <image>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
name="arcane-mcp-test-$$"

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

version="$(docker run --rm "$image" version)"
echo "version: $version"
grep -Eq '^arcane-mcp .+' <<<"$version" || { echo "unexpected version output" >&2; exit 1; }

user="$(docker image inspect --format '{{.Config.User}}' "$image")"
[ "$user" = "65532:65532" ] || { echo "user is '$user', want 65532:65532" >&2; exit 1; }

# Secret files readable for UID 65532, and the spec fixture: Arcane itself is
# not reachable (port 1), the service starts from the file.
chmod 0755 "$work"
printf 'container-test-api-key\n' >"$work/api-key"
printf 'container-test-token-0123456789abcdefghij\n' >"$work/token"
if [ -f "$root/testdata/openapi-v3.4.2.json.gz" ]; then
  cp "$root/testdata/openapi-v3.4.2.json.gz" "$work/spec.json.gz"
else
  echo "note: testdata/openapi-v3.4.2.json.gz is missing, using a minimal spec"
  printf '%s' '{"openapi":"3.1.0","info":{"version":"3.4.2"},"servers":[{"url":"/api"}],"paths":{"/environments":{"get":{"operationId":"ListEnvironments","tags":["Environments"]}}}}' >"$work/spec.json.gz"
fi
chmod 0644 "$work"/*

docker run -d --name "$name" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1::8080 \
  -v "$work:/run/secrets:ro" \
  -e ARCANE_URL=http://127.0.0.1:1 \
  -e ARCANE_API_KEY_FILE=/run/secrets/api-key \
  -e ARCANE_MCP_TOKEN_FILE=/run/secrets/token \
  -e ARCANE_MCP_SPEC_FILE=/run/secrets/spec.json.gz \
  "$image" >/dev/null

status=""
for _ in $(seq 1 30); do
  status="$(docker inspect --format '{{.State.Health.Status}}' "$name")"
  [ "$status" = "healthy" ] && break
  if [ "$(docker inspect --format '{{.State.Running}}' "$name")" != "true" ]; then
    echo "the container stopped:" >&2
    docker logs "$name" >&2
    exit 1
  fi
  sleep 2
done
if [ "$status" != "healthy" ]; then
  echo "health status is '$status' after 60 s" >&2
  docker logs "$name" >&2
  exit 1
fi
echo "health: $status"

port="$(docker port "$name" 8080/tcp | head -n1 | sed 's/.*://')"
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/mcp")"
[ "$code" = "401" ] || { echo "/mcp without a token answered $code, want 401" >&2; exit 1; }
echo "/mcp without token: $code"

health="$(curl -s "http://127.0.0.1:${port}/healthz")"
echo "healthz: $health"
jq -e '.status == "ok" and .mode == "read-only" and .tools > 0' >/dev/null <<<"$health" || { echo "unexpected healthz body" >&2; exit 1; }

if docker logs "$name" 2>&1 | grep -E 'container-test-(api-key|token)'; then
  echo "the log holds a secret" >&2
  exit 1
fi
echo "ok"

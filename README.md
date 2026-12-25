# arcane-mcp

An [MCP](https://modelcontextprotocol.io) server for the [Arcane](https://github.com/getarcaneapp/arcane) manager API (v3.4.2), written in Go.

- **Tools come from the live OpenAPI spec.** At start the service reads `/api/openapi.json` of the manager and turns operations into MCP tools. New endpoints stay **invisible** until a rule releases them.
- **Read-only by default.** Only `GET` operations become tools. Writing needs `ARCANE_MCP_MODE=read-write`, meant for a second instance with its own key and token.
- **Allowlist and denylist.** Built-in defaults expose what a read-only scoped key can read and keep out shells, secrets, users, roles, API keys, settings, backups, registries and webhooks.
- **Secrets only as files.** The Arcane API key and the Bearer tokens are read from files. `ARCANE_API_KEY` or `ARCANE_MCP_TOKEN` as plain variables stop the start with exit code 2.
- **Streamable HTTP with a Bearer token**, stateless (the way MCPortal talks to HTTP servers).
- **Container logs** are available as text with a size limit.
- A static binary in a distroless, nonroot image.

What the default policy exposes exactly is in [SPEC.md](SPEC.md) and `testdata/tools-readonly.golden`.

## Quick start

Create a **scoped** API key in Arcane (see [Security notes](#security-notes)), then:

```sh
umask 077
mkdir -p secrets
printf '%s\n' 'arc_the-arcane-api-key' > secrets/arcane-api-key
openssl rand -hex 32 > secrets/mcp-token          # at least 32 characters
chmod 0755 secrets && chmod 0644 secrets/*        # the container user (UID 65532) must read them

docker run -d --name arcane-mcp \
  --network arcane-net \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/secrets:/run/secrets:ro" \
  -e ARCANE_URL=http://arcane:3552 \
  -e ARCANE_API_KEY_FILE=/run/secrets/arcane-api-key \
  -e ARCANE_MCP_TOKEN_FILE=/run/secrets/mcp-token \
  ghcr.io/wackearl/arcane-mcp:<version>@sha256:<digest>
```

The image has no shell and needs no writable directory. Reach it on the Docker network (`http://arcane-mcp:8080/mcp`). Its `HEALTHCHECK` is built in (exec form).

```sh
curl -s http://arcane-mcp:8080/healthz      # {"status":"ok","tools":69,"mode":"read-only"}
curl -s -o /dev/null -w '%{http_code}\n' http://arcane-mcp:8080/mcp   # 401 without a token
```

### Dockerman (Unraid)

- Network: the one Arcane is on; no host port needed.
- Variables: only `ARCANE_URL` and the `*_FILE` ones; never put the key or token into a variable.
- Mount the secret files read-only at `/run/secrets`, readable for UID 65532.
- Extra parameters: `--read-only --cap-drop ALL --security-opt no-new-privileges`.
- Restart policy `unless-stopped`: if the spec is not reachable within `ARCANE_MCP_SPEC_WAIT` the service exits with 1 and Docker starts it again.

### MCPortal

```json
{
  "type": "http",
  "url": "http://arcane-mcp:8080/mcp",
  "headers": { "Authorization": "Bearer <token from the token file>" }
}
```

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `ARCANE_URL` | yes |  | Manager base URL without `/api`. The host always comes from here; the path prefix is the path part of `servers[0].url` in the spec (`/api` if empty or `/`), so a manager whose `ARCANE_APP_URL` has a path needs its public URL here, or an `ARCANE_APP_URL` without a path |
| `ARCANE_API_KEY_FILE` | yes |  | File with the Arcane API key; sent as `X-API-Key` |
| `ARCANE_MCP_TOKEN_FILE` | yes |  | File with Bearer tokens, one per line (rotation), each at least 32 characters |
| `ARCANE_MCP_LISTEN` | no | `:8080` | Listen address |
| `ARCANE_MCP_MODE` | no | `read-only` | `read-only` or `read-write` |
| `ARCANE_MCP_POLICY_FILE` | no |  | JSON policy, see below |
| `ARCANE_MCP_SPEC_FILE` | no |  | Read the spec from a file instead of the manager |
| `ARCANE_MCP_SPEC_WAIT` | no | `120s` | How long to fetch the spec before exit 1 |
| `ARCANE_MCP_CALL_TIMEOUT` | no | `30s` | Time limit per call, including the wait for a slot |
| `ARCANE_MCP_MAX_JSON_BYTES` | no | `262144` | Larger JSON answers are an error ("response too large, narrow the request (limit/start/filters)") |
| `ARCANE_MCP_MAX_TEXT_BYTES` | no | `262144` | Text downloads (logs): the **last** N bytes, after `[truncated: showing last N of M bytes]` |
| `ARCANE_MCP_MAX_INFLIGHT` | no | `8` | Concurrent calls to Arcane (1 to 1024) |
| `ARCANE_MCP_LOG_LEVEL` | no | `info` | `debug`, `info`, `warn`, `error` |
| `ARCANE_CA_FILE` | no |  | Extra CA (PEM) for an https manager |

The exact names and defaults are in `internal/config/config.go`; if a row here differs from the code, the code is right and this table is a bug.

Commands: `arcane-mcp serve` (default), `healthcheck`, `version`, `tools`.

## Policy

An operation becomes a tool when it passes every step:

1. **Mode.** `read-only` keeps `GET` only.
2. **Hard exclusions** (nothing lifts them): `text/event-stream` operations and path segments `ws`, `websocket`, `stream`, `attach`, `exec`, `shell`, `terminal`, `console`.
3. **Default denials** (tags and segments for secrets, users, backups and so on; list in [SPEC.md](SPEC.md)). Only `unsafe_allow` lifts one.
4. **Allowlist**: the policy file's `allow`, or the built-in default list.
5. **Denylist**: `deny` rules. **Deny always wins.**

Policy file (strict JSON, unknown fields are errors):

```json
{
  "allow": ["tag:Containers", "tool:get_version"],
  "deny": ["tool:get_container_edit_config"],
  "unsafe_allow": [],
  "redact_patterns": ["corp-[0-9]+"]
}
```

See SPEC.md for the rule syntax. An invalid rule stops the start with exit 2. Preview what a policy does:

```sh
arcane-mcp tools --spec-file testdata/openapi-v3.4.2.json.gz --policy-file policy.json
```

## Container logs

`download_container_logs` (`GET /agents/{id}/containers/{containerId}/logs/download`) returns the container's logs as text, cut to the **end** when larger than `ARCANE_MCP_MAX_TEXT_BYTES`. Arguments: `{ "id": "0", "containerId": "<id from list_containers>" }`. Arcane serves this as `application/octet-stream` with a `.log` file name; exactly that is treated as text. Other binary answers are refused.

## Redaction

Answers and errors are redacted. A name is sensitive (case does not matter) if it

- contains `password`, `passwd`, `secret`, `token`, `apikey`, `api_key`, `private_key`, `credential`, `requirepass` or `authorization`,
- has `pass`, `pwd` or `pw` as a whole segment between `_`, `-`, `.` or the ends of the name (`DB_PASS`, `SMTP_PWD`, but not `BYPASS` or `PASSENGER`),
- or ends in `_key`, `-key` or `.key` (`JWT_KEY`, `x-api-key`, `signing.key`).

What is masked:

- JSON keys with such a name and a string value, `NAME=VALUE`, and YAML `NAME: value` lines.
- The password of a URL under any name: `DATABASE_URL=postgres://u:pw@host/db` becomes `postgres://u:***@host/db`, `redis://:pw@host` becomes `redis://:***@host`.
- The value of such a flag: `--requirepass pw`, `--password=pw`, and in JSON arrays such as `Config.Cmd` the element after `"--requirepass"`.
- `Bearer` and `Basic` credentials, the loaded secrets themselves, and matches of `redact_patterns`.

### Known limits

**This is best effort, not a security boundary.** The boundary is the scoped API key. Not found, for example:

- Names outside the patterns: `DB_CREDS`, `AUTH`, `AWS_ACCESS_KEY_ID`, camel case such as `dbPass`, and a bare `KEY=`.
- PEM blocks and Base64 data without a telltale name.
- A URL without a password part (a token as the user name), or a password with an unencoded `/`, `?` or `#`.
- Flag values in other forms: short flags such as `-p pw`, or a flag and its value on two lines of a YAML list.
- JSON keys whose value is not a string.
- Free text in logs.

## Security notes

- **Use a scoped API key, never a personal one.** A personal Arcane API key inherits every right of its owner; the read-only default would then be the only barrier.
- Tokens: at least 32 random characters. Rotate by adding a second line to the token file, restarting, then removing the old line.
- Constant-time token comparison; a wrong token gets `401` without a hint. Keys, tokens, headers and argument values are never logged.
- Redirects from Arcane are never followed.
- Path parameters accept only `[A-Za-z0-9._~:@+=-]` (max 256, not `.`/`..`).
- Some read-only tools make Arcane talk to the outside: `check_image_update` and `get_image_release_notes` contact the registry that their `imageRef` argument names, and `search_images` sends its `term` to Docker Hub in the name of the manager host. Block what you do not want: `"deny": ["tool:check_image_update", "tool:get_image_release_notes", "tool:search_images"]`.
- Report vulnerabilities as in [SECURITY.md](SECURITY.md).

## Updates

Before updating Arcane, compare the tools of the new spec with the committed list:

```sh
curl -s http://arcane:3552/api/openapi.json > new.json
arcane-mcp tools --spec-file new.json | diff - testdata/tools-readonly.golden
```

A renamed `operationId` is a new tool name; adjust locks in MCPortal first. The spec is read at start: restart after an Arcane update. The service logs the Arcane version and warns if it is not 3.4.2. Golden files change with `go test ./internal/tools -update`.

## Build and test

```sh
go build ./... && go vet ./... && golangci-lint run
go test -race -count=1 ./...
go test -tags integration -count=1 ./internal/integration   # needs a real manager, see ci.yml
```

## Credits

[lukeeexd/arcane-mcp](https://github.com/lukeeexd/arcane-mcp) gave the idea (tools from the OpenAPI document, GET-only switch, Docker with HTTP and Bearer token). arcane-mcp is an independent Go implementation; no code was taken from it.

## License

MIT, see [LICENSE](LICENSE).

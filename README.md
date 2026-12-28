# arcane-mcp

An [MCP](https://modelcontextprotocol.io) server for the [Arcane](https://github.com/getarcaneapp/arcane) manager API (v3.4.2), written in Go.

- **Tools come from the live OpenAPI spec.** At start the service reads `/api/openapi.json` of the manager and turns operations into MCP tools. New endpoints stay **invisible** until a rule releases them.
- **Read-only by default.** Only `GET` operations become tools. A fixed catalog adds write tools (`ARCANE_MCP_MODE=read-write`) and delete tools (`read-write-delete`), see [Modes](#modes).
- **Allowlist and denylist.** Built-in defaults expose what a read-only scoped key can read and keep out shells, secrets, users, roles, API keys, settings, backups, registries and webhooks.
- **Secrets only as files.** The Arcane API key and the Bearer tokens are read from files. `ARCANE_API_KEY` or `ARCANE_MCP_TOKEN` as plain variables stop the start with exit code 2.
- **Streamable HTTP with a Bearer token**, stateless (the way MCPortal talks to HTTP servers).
- **Container logs** are available as text with a size limit, whole or only the last lines.
- **Commands in a container** only if you switch them on, see [Commands in a container](#commands-in-a-container).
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
curl -s http://arcane-mcp:8080/healthz      # {"status":"ok","tools":70,"mode":"read-only"}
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

## Modes

| `ARCANE_MCP_MODE` | Tools with the default policy | What they can do |
|---|---|---|
| `read-only` (default) | 70 | read |
| `read-write` | 87 | read, and 17 write tools: start, stop, restart, redeploy, update, pull, check, create, change |
| `read-write-delete` | 97 (98 with `container_exec`) | all of the above, and 10 delete tools, all named `delete_*` |

The write and delete tools are a fixed list, not the rest of the API: there is no tool to create or edit a container directly, to build images or to change Arcane's users, keys or settings, in any mode. The one way to a shell is `container_exec`, which is off by default (see [Commands in a container](#commands-in-a-container)). The full list with the Arcane operations is in [SPEC.md](SPEC.md).

**The compose tools `create_project`, `update_project`, `deploy_project` and `redeploy_project` are effectively root on the Docker host:** whoever calls them in `read-write` or `read-write-delete` can run arbitrary compose content, including privileged containers and bind mounts. Lock them behind an approval, or remove them with a `deny` rule.

- `ARCANE_MCP_WRITE_TIMEOUT` is the time limit of every write and delete tool. The streaming tools (pull, deploy) answer `"status":"running"` with an `activityId` when the time is up; the operation goes on in Arcane and is followed with `get_activity`. The other write and delete tools answer with an error that says the operation may still be running: check its state before you retry. Make sure the time limit of your MCP client is longer than the write timeout.
- `recreateVolumes`, `removeOrphans`, `build` and registry credentials cannot be passed to the tools; pulls use the registries stored in Arcane.
- Arcane may still build an image during a deploy when the stored compose file has a `build:` section, although a call cannot request a build.
- The deploy of a project that is managed from Git always removes orphan containers, although `removeOrphans` cannot be passed.
- If `pruneAfterUpdating` is on in Arcane (it is off by default) and the key has `images:delete`, write tools that update containers or projects can delete old images.
- `sync_environment` deletes registries on the agent that the manager does not know. It has not been tested against a real remote environment.
- `update_project` cannot delete the override file: `removeOverride` and an empty `overrideContent` are refused.
- The value of every `envContent` key in an answer is replaced by `***`.

### Commands in a container

`container_exec` runs one command with `/bin/sh` in a running container. Arguments: `{ "id": "0", "containerId": "<id from list_containers>", "command": "ls -l /data" }`; the command has at most 8192 bytes and may have several lines. The answer is `{"status":"done","exitCode":0,"output":"..."}`.

**`container_exec` is off by default. Add `container_exec` to `unlock.tools` in MCPortal before setting `ARCANE_MCP_EXEC=true`; the pattern `delete_*` does not cover it.** The switch also needs `ARCANE_MCP_MODE=read-write-delete`, and the API key needs `containers:exec`.

- A command can read every secret of the container; redaction does not stop a command that encodes its output. In a container with the Docker socket, or in a privileged one, it amounts to root on the Docker host.
- It needs `/bin/sh` in the image. stdout and stderr are combined, and the command gets no input.
- An exit code other than 0 is an answer, not an error. Of a long output the end is kept, at most `ARCANE_MCP_MAX_TEXT_BYTES`, with `"truncated":true`; a first line that is cut is left out.
- `ARCANE_MCP_WRITE_TIMEOUT` is the time limit. When it ends first, the answer is `"status":"running"` with the output so far, and the command may go on in the container.
- A `deny` rule removes the tool; `allow` and `unsafe_allow` cannot add it.

### Permissions of the API key

Use one scoped key and add grants to it, per environment. **`environments:sync` is a global permission in Arcane: grant it without an environment**, a grant for one environment is refused with 403. Arcane adds the read permissions a grant requires (`*:list`, `*:read`, `activities:read`, `system:read`).

| Mode | Grants in addition to those for reading |
|---|---|
| `read-write` | `containers:start`, `containers:stop`, `containers:restart`, `containers:redeploy`, `image-updates:apply`, `images:pull`, `image-updates:check`, `environments:sync`, `projects:deploy`, `projects:restart`, `projects:update`, `projects:create`, `networks:create`, `volumes:create` |
| `read-write-delete` | `containers:exec` only if you use `container_exec`; the grants of `read-write`, and `containers:delete`, `images:delete`, `volumes:delete`, `networks:delete`, `projects:delete`, `projects:down`, `images:prune`, `networks:prune`, `volumes:prune`, `system:prune` |

The grants are the upper limit of what arcane-mcp can do; the mode and the policy only narrow it.

### Locking tools in MCPortal

All delete tools share the prefix `delete_`, so one entry locks them, together with the two tools that write compose content and `container_exec`, which needs an entry of its own:

```json
"unlock": { "tools": ["delete_*", "update_project", "create_project", "container_exec"], "maxMinutes": 15 }
```

A lock in MCPortal does not protect against someone who calls arcane-mcp directly with its Bearer token: keep the service on an internal network without a host port.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `ARCANE_URL` | yes |  | Manager base URL without `/api`. The host always comes from here; the path prefix is the path part of `servers[0].url` in the spec (`/api` if empty or `/`), so a manager whose `ARCANE_APP_URL` has a path needs its public URL here, or an `ARCANE_APP_URL` without a path |
| `ARCANE_API_KEY_FILE` | yes |  | File with the Arcane API key; sent as `X-API-Key` |
| `ARCANE_MCP_TOKEN_FILE` | yes |  | File with Bearer tokens, one per line (rotation), each at least 32 characters |
| `ARCANE_MCP_LISTEN` | no | `:8080` | Listen address |
| `ARCANE_MCP_MODE` | no | `read-only` | `read-only`, `read-write` or `read-write-delete`, see [Modes](#modes) |
| `ARCANE_MCP_EXEC` | no | `false` | `true` offers `container_exec`; needs the mode `read-write-delete`, see [Commands in a container](#commands-in-a-container) |
| `ARCANE_MCP_POLICY_FILE` | no |  | JSON policy, see below |
| `ARCANE_MCP_SPEC_FILE` | no |  | Read the spec from a file instead of the manager |
| `ARCANE_MCP_SPEC_WAIT` | no | `120s` | How long to fetch the spec before exit 1 |
| `ARCANE_MCP_CALL_TIMEOUT` | no | `30s` | Time limit per call of a read tool, including the wait for a slot |
| `ARCANE_MCP_WRITE_TIMEOUT` | no | `90s` | Time limit per call of a write or delete tool and of `container_exec` (`1s` to `10m`) |
| `ARCANE_MCP_MAX_JSON_BYTES` | no | `262144` | Larger JSON answers are an error ("response too large, narrow the request (limit/start/filters)") |
| `ARCANE_MCP_MAX_TEXT_BYTES` | no | `262144` | Text downloads (logs): the **last** N bytes, after `[truncated: showing last N of M bytes]`; also the limit for the output of `container_exec` |
| `ARCANE_MCP_MAX_INFLIGHT` | no | `8` | Concurrent calls to Arcane (1 to 1024) |
| `ARCANE_MCP_LOG_LEVEL` | no | `info` | `debug`, `info`, `warn`, `error` |
| `ARCANE_CA_FILE` | no |  | Extra CA (PEM) for an https manager |

The exact names and defaults are in `internal/config/config.go`; if a row here differs from the code, the code is right and this table is a bug.

Commands: `arcane-mcp serve` (default), `healthcheck`, `version`, `tools`.

## Policy

An operation becomes a tool when it passes every step:

1. **Mode.** Only `GET` operations pass the policy as tools. The write and delete tools come from the catalog, as the mode permits; for them, steps 2, 3 and 5 apply, and `allow` and `unsafe_allow` do nothing.
2. **Hard exclusions** (nothing lifts them): `text/event-stream` operations and path segments `ws`, `websocket`, `stream`, `attach`, `exec`, `shell`, `terminal`, `console`. `container_exec` is not an operation of the spec: only `ARCANE_MCP_EXEC` adds it, and of these steps only step 5 applies.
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

`container_logs_tail` returns only the last lines: the same arguments and `lines` (1 to 5000, default 200). `container_logs_tail` still makes Arcane transfer the whole log, so a very large log can run into `ARCANE_MCP_CALL_TIMEOUT`. The byte limit applies here too; a first line that is cut is left out. The tool exists only where the policy offers `download_container_logs`, and a `deny` rule can remove it alone.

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
- The whole value of every JSON key `envContent` (the content of a `.env` file).

What a caller sends in `composeContent` or `envContent` is its own input; it comes back redacted by the rules above, which are best effort.

### Known limits

**This is best effort, not a security boundary.** The boundary is the scoped API key. Not found, for example:

- Names outside the patterns: `DB_CREDS`, `AUTH`, `AWS_ACCESS_KEY_ID`, camel case such as `dbPass`, and a bare `KEY=`.
- PEM blocks and Base64 data without a telltale name.
- A URL without a password part (a token as the user name), or a password with an unencoded `/`, `?` or `#`.
- Flag values in other forms: short flags such as `-p pw`, or a flag and its value on two lines of a YAML list.
- JSON keys whose value is not a string.
- Free text in logs.

## Security notes

- **Use a scoped API key, never a personal one.** A personal Arcane API key inherits every right of its owner; the mode would then be the only barrier.
- Leave the mode at `read-only` unless you need more, and grant only the permissions of the tools you use (see [Modes](#modes)).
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
arcane-mcp tools --spec-file new.json --mode read-write | diff - testdata/tools-readwrite.golden
arcane-mcp tools --spec-file new.json --mode read-write-delete | diff - testdata/tools-read-write-delete.golden
arcane-mcp tools --spec-file new.json --mode read-write-delete --exec | diff - testdata/tools-read-write-delete-exec.golden
```

`container_exec` uses a path that the spec does not list, so this comparison does not notice a change there: try the tool after an Arcane update.

A renamed `operationId` is a new tool name; adjust locks in MCPortal first. If an operation of the write and delete catalog is gone, the start in those modes fails and names it. The spec is read at start: restart after an Arcane update. The service logs the Arcane version and warns if it is not 3.4.2. Golden files change with `go test ./internal/tools -update`.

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

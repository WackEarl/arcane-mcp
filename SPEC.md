# arcane-mcp: decisions (v1)

This file records what was decided on purpose. The source of truth for names and defaults is the code (`internal/policy`, `internal/config`); the golden files under `testdata/` show the resulting tools.

## Source of the tools

- arcane-mcp reads `<ARCANE_URL>/api/openapi.json` (OpenAPI 3.1.0). **The endpoint is public and needs no key** (Arcane `SpecRoutes`, `EndpointAccessPublic`; confirmed in CI against the real manager v3.4.2). arcane-mcp first fetches the spec without a key and sends it only after 401/403.
- Fixture: `testdata/openapi-v3.4.2.json.gz`, JSON sha256 `22ac5dbf763217acde913ccff22db8fbcb7903aa7818b42a13295294f22f043e`. Origin: artifact `live.json` of CI run 51087248064, recorded from a real manager `ghcr.io/getarcaneapp/manager:v3.4.2` (digest `sha256:1456af39f66f051633a6d8fd1cbab8f8650464ebb2aff14137270604fc1c5e0c`). The CLI variant (`./arcane openapi`) differs only in `servers[0].url` (`http://localhost:/api`).
- `servers[0].url` of the real spec is `<ARCANE_APP_URL>/api`. The **host** always comes from `ARCANE_URL`; the **path prefix** is the path part of `servers[0].url` (`/api` if empty or `/`). If the manager's `ARCANE_APP_URL` has a path (for example `https://host/arcane`), the spec says `/arcane/api` and that prefix does not fit direct access to `:3552`: then point `ARCANE_URL` at the public URL, or run `ARCANE_APP_URL` without a path.
- Tool name = `operationId` in snake_case (at most 64 characters, otherwise shortened with a hash). Collisions are a start-up error (exit 2).
- `$ref` are resolved inline (depth at most 8, cycles become `{}`).
- Operations with a non-JSON request body (multipart, octet stream) are skipped; `create_project` of the catalog is the exception (see below).

## Default policy v1

Order: mode, hard exclusions, default denials, allow list, deny list (deny wins). `unsafe_allow` only lifts default denials and then also counts as allow.

- **Modes:** `read-only` (default), `read-write`, `read-write-delete`. In every mode the policy lets only `GET` operations become tools; writing and deleting tools come from the catalog below. **Read-only** has no others. Deviation from the wording of the ticket: `HEAD` is left out, so that criterion 02 (no non-GET) comes to 0; HEAD operations have no body.
- **Hard exclusions:** operations with `text/event-stream`; path segments `ws`, `websocket`, `stream`, `attach`, `exec`, `shell`, `terminal`, `console`. They hold for every operation of the spec. `container_exec` is the one exception: it is not in the spec, has a constant path and needs its own switch (see below).
- **Allowed tags:** Containers, Projects, Images, Volumes, Networks, Environments, Events, System, Image Updates, Vulnerabilities, Activities, Health, Version.
- **Default denials (tags):** Users, Roles, API Keys, Auth, OIDC, Passkeys, MFA, Settings, System Backups, S3 Destinations, Federated Credentials, Variables, Container Registries, Notifications, Webhooks, Customize, Mobile Push, Uploads, Builds, Project Workspace, Volume Workspace, Volume Backup, Application Images, Swarm, GitOps Syncs, Templates, Diagnostics, JobSchedules, Groups (RBAC groups, with write access to membership and roles). **In addition**, after checking the real spec: Project Backup, Build Workspace, Enrollment, Git Repositories.
- The tag `Playwright` is denied as a precaution; it is not present in v3.4.2.
- **Default denials (path segments, exact comparison):** secrets, secret, env, variables, files, file, archive, backup, backups, restore, credentials, keys, tokens; **in addition:** mtls, deployment, pair, export (mTLS keys, deployment snippets with agent tokens, pairing, export of image tarballs).
- The tag `Jobs` from the ticket does not exist in v3.4.2 and is not in the allow list.

Rule syntax: `tag:<glob>`, `tool:<glob>`, `path:<glob>`, `method:<METHOD>`, combined with `&` (AND). Globs follow `path.Match`; tag and tool ignore case. `path:` is compared with the path of the spec without the server prefix (for example `/agents/{id}/containers`). Invalid rule: `policy: invalid rule <rule>`, exit 2.

## Findings on v3.4.2

- Paths go through `/agents/{id}/...` (not `/environments/...`); the local environment has the ID `0`.
- **Log download:** operation `download-container-logs`, tool `download_container_logs`, `GET /agents/{id}/containers/{containerId}/logs/download`. Answer: `application/octet-stream` with a `Content-Disposition` file name `*.log` (plain text, the Docker stream is already demultiplexed). **Deviation:** `octet-stream` otherwise counts as binary; with the file extension `.log` or `.txt`, arcane-mcp treats it as text (output: the last `ARCANE_MCP_MAX_TEXT_BYTES`, preceded by `[truncated: showing last N of M bytes]`).
- **Terminal:** Arcane runs commands only through the WebSocket `GET /agents/{id}/ws/containers/{containerId}/terminal` (`backend/api/ws/exec.go`), which the spec does not list. It starts one shell on a terminal, takes no command and reports no exit code. Without `containers:exec` the handshake gets 403.
- `wait_for_environment_changes` is a long poll: it runs up to `ARCANE_MCP_CALL_TIMEOUT` and then ends with an error. This is intended.
- Access: personal API keys inherit all rights of their owner. Hence the requirement of a scoped key (README).
- Static admin key for tests: `ARCANE_ADMIN_STATIC_API_KEY` (prefix `arc_`; `backend/internal/config/config.go`), together with `ARCANE_ENCRYPTION_KEY` (at least 32 characters).

## Write and delete tools (v0.2)

A fixed catalog in `internal/catalog` is the only source of tools that are not `GET`. A catalog tool exists when the mode permits its class, its `operationId` is in the spec (otherwise start-up fails with exit 2 and names the tool), no hard exclusion or default denial hits it, and no `deny` rule matches. `allow` and `unsafe_allow` never add a catalog tool and never turn another non-`GET` operation into a tool. The catalog passes the tag allow list, not the default denials.

**Classification rule:** **D** (delete) = the action leaves **fewer resources or less data** than before (container, image, volume, network, project or their data; prune as well). **W** (write) = every other changing action (start, stop, recreate, create, change, pull, check). Recreating (restart, redeploy, update) is W.

**Naming:** every D tool name begins with `delete_`, and no other tool does. The names are the contract with MCPortal locks (`unlock.tools`). Operations that take an `action` query parameter are split into one tool per action; the action is fixed and is not an argument.

**Write tools (W, 17)**, offered in `read-write` and `read-write-delete`:

| Tool | Operation | Arcane permission |
|---|---|---|
| `start_container` | `container-action` (`action=start`) | `containers:start` |
| `stop_container` | `container-action` (`action=stop`) | `containers:stop` |
| `restart_container` | `container-action` (`action=restart`) | `containers:restart` |
| `redeploy_container` | `redeploy-container` | `containers:redeploy` |
| `update_container` | `update-container` | `image-updates:apply` |
| `pull_image` | `pull-image` | `images:pull` |
| `check_images` | `check-images` | `image-updates:check` |
| `sync_environment` | `syncEnvironment` | `environments:sync` |
| `deploy_project` | `deploy-project` (`action=up`) | `projects:deploy` |
| `redeploy_project` | `deploy-project` (`action=redeploy`) | `projects:deploy` |
| `pull_project_images` | `deploy-project` (`action=pull`) | `projects:deploy` |
| `restart_project` | `project-action` (`action=restart`) | `projects:restart` |
| `update_project_services` | `project-action` (`action=updateservices`) | `projects:update` |
| `update_project` | `update-project` | `projects:update` |
| `create_project` | `create-project` | `projects:create` |
| `create_network` | `create-network` | `networks:create` |
| `create_volume` | `create-volume` | `volumes:create` |

**Delete tools (D, 10)**, offered in `read-write-delete` only:

| Tool | Operation | Arcane permission |
|---|---|---|
| `delete_container` | `delete-container` | `containers:delete` |
| `delete_image` | `remove-image` | `images:delete` |
| `delete_volume` | `remove-volume` | `volumes:delete` |
| `delete_network` | `delete-network` | `networks:delete` |
| `delete_project` | `destroy-project` | `projects:delete` |
| `delete_project_deployment` | `project-action` (`action=down`) | `projects:down` |
| `delete_unused_images` | `prune-images` | `images:prune` |
| `delete_unused_networks` | `prune-networks` | `networks:prune` |
| `delete_unused_volumes` | `prune-volumes` | `volumes:prune` |
| `delete_unused_resources` | `prune-all` | `system:prune` |

Behaviour of the catalog tools:

- **Grants:** the permissions are granted per environment, except `environments:sync`, which is global in Arcane (scope of the resource `environments` in `backend/pkg/authz/catalog.go`); a grant for one environment only gets 403. A sync pushes resources to a remote environment; on the local environment `0` Arcane v3.4.2 answers 500. `sync_environment` is not tested against a real remote environment: the integration test only shows that the permission check passes and that the local environment answers 500.
- **Time limit:** `ARCANE_MCP_WRITE_TIMEOUT` (default 90s, 1s to 10m) instead of `ARCANE_MCP_CALL_TIMEOUT`.
- **Fields that a call may not carry:** `recreateVolumes`, `removeOrphans` and `build` (deploy and redeploy), `auth` and `credentials` (`pull_image`), `credentials` (`check_images`), `removeOverride` (`update_project`). `update_project` also refuses an empty or blank `overrideContent`, because Arcane deletes the override file then. Registry access comes from the registries stored in Arcane. Building is not a goal: a call cannot request a build, but Arcane itself may still build a service whose stored compose file has a `build:` section when it deploys the project.
- **Streams:** `application/x-json-stream` is read line by line. The answer is `{"status":"done"|"running"|"error","activityId":...,"output_tail":...}`. `running` means the time limit ended first; it is not an error, and the operation is followed with `get_activity`. A line longer than 1 MiB is replaced by `[line too long]`, and `note` says once that a line was dropped and may have contained an error; the status stays as it is.
- **Time limit without a stream:** when a W or D call runs out of time after the request was sent, before the answer or in the middle of it, the error is `Arcane unreachable: timeout; the operation may still be running in Arcane; check its state before retrying`. Read tools, calls that never got a slot, canceled calls and connection failures do not get the addition.
- **Error bodies (all tools):** at most 64 KiB of a failing answer are read. If a JSON body is longer or breaks off, only the HTTP status is passed on (with the hint about the scoped key for 401 and 403), because the redaction by field names needs complete JSON. Cut plain text is passed on, redacted and shortened.
- **`create_project`** takes `id`, `name`, `composeContent`, `envContent` and `tags` and sends multipart with the parts `project` and `manifest` (`{"fileChanges":[]}`), without files.
- **Request body schemas** carry no read-only properties of the spec.
- **Annotations:** W `readOnlyHint=false`, `destructiveHint=false`; D `readOnlyHint=false`, `destructiveHint=true`.
- **Redaction:** answers and errors of every tool are redacted; the value of the JSON key `envContent` is replaced as a whole.

## Last lines of a log

`container_logs_tail` (read tool, every mode) calls `download-container-logs` and cuts the answer to the last `lines` lines (1 to 5000, default 200) in arcane-mcp.

- It exists when the policy offers `download_container_logs` and no `deny` rule matches `container_logs_tail`. An update therefore never opens a log that was locked.
- Arcane also has a log WebSocket with a `tail` parameter. It is not used: it drops a client that is too slow in the same way as it ends, reports errors as log lines, and its JSON format removes indentation. The price is that Arcane transfers the whole log.
- Memory stays bounded by `ARCANE_MCP_MAX_TEXT_BYTES`. If that limit leaves fewer lines than asked for, a first line that is cut is left out and `[truncated: showing last N of M bytes]` stands in front. A line break at the end does not count as a line.

## Commands in a container

`container_exec` is the only tool that is not an operation of the spec.

- **Switch:** `ARCANE_MCP_EXEC=true`, only with `read-write-delete` (otherwise exit 2). `deny` rules can remove the tool, `allow` and `unsafe_allow` cannot add it. The client checks the switch and the mode again before it connects, whatever the tool table says. Annotations: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`. The name does not begin with `delete_`, so an MCPortal lock needs an entry of its own.
- **Request:** the same HTTP client as every other call (CA, no redirects), `X-API-Key`, no `Origin`, fixed query `cols=200&rows=50`. `shell` and `user` are not arguments: it is always `/bin/sh` as the user of the container. One call takes one slot of `ARCANE_MCP_MAX_INFLIGHT`; `ARCANE_MCP_WRITE_TIMEOUT` covers the wait, the handshake and the command.
- **Input:** the command goes into a shell variable as octal escapes, in lines below 1024 bytes, because a terminal drops what a line has beyond 4096. None of its characters reaches the line editing of the shell. It runs in a subshell with `</dev/null`, between two markers with 32 random hex digits. The input holds the markers in two parts, so the echo of the terminal never holds a whole one.
- **Output:** what stands between the markers; the exit code follows the second one. `\r\n` becomes `\n`, CSI and OSC sequences are removed, the text is redacted before it is put into JSON. The end of the output is kept, at most `ARCANE_MCP_MAX_TEXT_BYTES`, without a first line that is cut.
- **Answers:** `done` with `exitCode`, whatever its value; `running` when the time limit ends first. Errors: a refused handshake (HTTP status), a shell that did not start (with the text of Arcane, without the echo of the input), and a connection that ended before the command (exit code unknown, with the end of the output). When arcane-mcp closes the connection, Arcane sends Ctrl-C, Ctrl-D and `exit` to the shell; that this ends the command is not guaranteed.
- **Dependency:** `github.com/coder/websocket` v1.8.17, the version Arcane uses, without further dependencies.

## Further decisions

- Transport: streamable HTTP, stateless, JSON answers (`Stateless`, `JSONResponse`), as MCPortal expects it as an HTTP client. SDK: `github.com/modelcontextprotocol/go-sdk` v1.9.1.
- Protection: bearer token by SHA-256 and `ConstantTimeCompare`; 401 with `WWW-Authenticate: Bearer`.
- Path parameters: characters `[A-Za-z0-9._~:@+=-]`, at most 256, not `.`/`..`; a violation is a tool error before any request. A catalog tool also refuses a value that would turn its path into another fixed route of the same method. These routes are derived at start from all operations of the spec, also from those that are never tools. In v3.4.2 this concerns `containerId` = `compose` (`start_container`, `stop_container`, `restart_container`) and `projectId` = `import` (`restart_project`, `update_project_services`, `delete_project_deployment`). A container that is really named `compose` is reached by its ID. Read tools do not have this check.
- The upstream client checks again (defense in depth): in `read-only` it refuses every method except GET/HEAD, and it refuses a class W operation below `read-write` and a class D operation below `read-write-delete`, before any network access. Redirects are never followed.
- Redaction (best effort): see README. The value of `envContent` is replaced as a whole; for compose contents that project answers may carry, the name rules apply. The limit is the scoped key.
- Golden files are updated with `go test ./internal/tools -update` (not `./...`, because other packages do not know the flag).
- Logs: one line per call (tool, status, duration, bytes), never arguments, headers, bodies or secrets.
- The integration test (`-tags integration`) and the CI job run against the real manager v3.4.2.

## Deliberate limits of v1

- No tools with a multipart or binary request body and no streams, with these exceptions from the catalog: `create_project` (multipart), and the streaming tools `pull_image`, `deploy_project`, `redeploy_project`, `pull_project_images`.
- `container_exec` is the only WebSocket tool. No interactive session, no `attach`, no choice of shell or user, no file transfer, no following of logs.
- The spec is read only at start-up.
- No multiple keys or rights per token.

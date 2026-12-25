# arcane-mcp: decisions (v1)

This file records what was decided on purpose. The source of truth for names and defaults is the code (`internal/policy`, `internal/config`); the golden files under `testdata/` show the resulting tools.

## Source of the tools

- arcane-mcp reads `<ARCANE_URL>/api/openapi.json` (OpenAPI 3.1.0). **The endpoint is public and needs no key** (Arcane `SpecRoutes`, `EndpointAccessPublic`; confirmed in CI against the real manager v3.4.2). arcane-mcp first fetches the spec without a key and sends it only after 401/403.
- Fixture: `testdata/openapi-v3.4.2.json.gz`, JSON sha256 `22ac5dbf763217acde913ccff22db8fbcb7903aa7818b42a13295294f22f043e`. Origin: artifact `live.json` of CI run 51087248064, recorded from a real manager `ghcr.io/getarcaneapp/manager:v3.4.2` (digest `sha256:1456af39f66f051633a6d8fd1cbab8f8650464ebb2aff14137270604fc1c5e0c`). The CLI variant (`./arcane openapi`) differs only in `servers[0].url` (`http://localhost:/api`).
- `servers[0].url` of the real spec is `<ARCANE_APP_URL>/api`; arcane-mcp uses `ARCANE_URL` + `/api` and ignores the server entry.
- Tool name = `operationId` in snake_case (at most 64 characters, otherwise shortened with a hash). Collisions are a start-up error (exit 2).
- `$ref` are resolved inline (depth at most 8, cycles become `{}`).
- Operations with a non-JSON request body (multipart, octet stream) are skipped.

## Default policy v1

Order: mode, hard exclusions, default denials, allow list, deny list (deny wins). `unsafe_allow` only lifts default denials and then also counts as allow.

- **Mode read-only** permits only `GET`. Deviation from the wording of the ticket: `HEAD` is left out, so that criterion 02 (no non-GET) comes to 0; HEAD operations have no body.
- **Hard exclusions:** operations with `text/event-stream`; path segments `ws`, `websocket`, `stream`, `attach`, `exec`, `shell`, `terminal`, `console`.
- **Allowed tags:** Containers, Projects, Images, Volumes, Networks, Environments, Events, System, Image Updates, Vulnerabilities, Activities, Health, Version.
- **Default denials (tags):** Users, Roles, API Keys, Auth, OIDC, Passkeys, MFA, Settings, System Backups, S3 Destinations, Federated Credentials, Variables, Container Registries, Notifications, Webhooks, Customize, Mobile Push, Uploads, Builds, Project Workspace, Volume Workspace, Volume Backup, Application Images, Swarm, GitOps Syncs, Templates, Diagnostics, JobSchedules. **In addition**, after checking the real spec: Project Backup, Build Workspace, Enrollment, Git Repositories, Playwright.
- **Default denials (path segments, exact comparison):** secrets, secret, env, variables, files, file, archive, backup, backups, restore, credentials, keys, tokens; **in addition:** mtls, deployment, pair, export (mTLS keys, deployment snippets with agent tokens, pairing, export of image tarballs).
- The tag `Jobs` from the ticket does not exist in v3.4.2 and is not in the allow list.

Rule syntax: `tag:<glob>`, `tool:<glob>`, `path:<glob>`, `method:<METHOD>`, combined with `&` (AND). Globs follow `path.Match`; tag and tool ignore case. `path:` is compared with the path of the spec without the server prefix (for example `/agents/{id}/containers`). Invalid rule: `policy: invalid rule <rule>`, exit 2.

## Findings on v3.4.2

- Paths go through `/agents/{id}/...` (not `/environments/...`); the local environment has the ID `0`.
- **Log download:** operation `download-container-logs`, tool `download_container_logs`, `GET /agents/{id}/containers/{containerId}/logs/download`. Answer: `application/octet-stream` with a `Content-Disposition` file name `*.log` (plain text, the Docker stream is already demultiplexed). **Deviation:** `octet-stream` otherwise counts as binary; with the file extension `.log` or `.txt`, arcane-mcp treats it as text (output: the last `ARCANE_MCP_MAX_TEXT_BYTES`, preceded by `[truncated: showing last N of M bytes]`).
- `wait_for_environment_changes` is a long poll: it runs up to `ARCANE_MCP_CALL_TIMEOUT` and then ends with an error. This is intended.
- Access: personal API keys inherit all rights of their owner. Hence the requirement of a scoped key (README).
- Static admin key for tests: `ARCANE_ADMIN_STATIC_API_KEY` (prefix `arc_`; `backend/internal/config/config.go`), together with `ARCANE_ENCRYPTION_KEY` (at least 32 characters).

## Further decisions

- Transport: streamable HTTP, stateless, JSON answers (`Stateless`, `JSONResponse`), as MCPortal expects it as an HTTP client. SDK: `github.com/modelcontextprotocol/go-sdk` v1.9.1.
- Protection: bearer token by SHA-256 and `ConstantTimeCompare`; 401 with `WWW-Authenticate: Bearer`.
- Path parameters: characters `[A-Za-z0-9._~:@+=-]`, at most 256, not `.`/`..`; a violation is a tool error before any request.
- In read-only, the upstream client refuses every method except GET/HEAD a second time (defense in depth); redirects are never followed.
- Redaction (best effort): see README. Contents of compose and env files that project answers may carry are only covered by the name rules. The limit is the scoped key.
- Golden files are updated with `go test ./internal/tools -update` (not `./...`, because other packages do not know the flag).
- Logs: one line per call (tool, status, duration, bytes), never arguments, headers, bodies or secrets.
- The integration test (`-tags integration`) and the CI job run against the real manager v3.4.2.

## Deliberate limits of v1

- No tools with a multipart or binary request body, no streams.
- The spec is read only at start-up.
- No multiple keys or rights per token.

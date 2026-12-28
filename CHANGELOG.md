# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic versioning.

## [Unreleased]

## [0.3.0] - 2026-12-28

### Added

- `container_logs_tail` returns the last lines of a container's log (1 to 5000, default 200). It exists where `download_container_logs` does.
- `container_exec` runs a command in a container and returns its output and exit code. It is off by default and needs `ARCANE_MCP_EXEC=true` and the mode `read-write-delete`. Lock it in MCPortal before you switch it on; `delete_*` does not cover it.
- `arcane-mcp tools --exec` shows the tool table with `container_exec`.

## [0.2.0] - 2026-12-26

### Added

- Mode `read-write-delete`.
- A catalog of 27 tools: 17 write tools and 10 delete tools (all named `delete_*`).
- `ARCANE_MCP_WRITE_TIMEOUT` as the time limit of write and delete tools.
- Streaming answers and the multipart upload of `create_project` for the catalog tools.
- Tests for every default denial, canary tests for the log output and an integration test with scoped API keys.

### Changed

- `read-write` now means the read tools and the 17 write tools; it no longer turns every permitted operation into a tool.
- The value of every `envContent` key in an answer is always `***`.
- Redaction also masks more secret names, URL passwords and flag values.
- The tag `Groups` is denied by default.
- `SPEC.md` is written in English.
- The answer of a streaming tool says in `note` when a line longer than 1 MiB was dropped.
- When a write or delete tool without a stream runs out of time, the error says that the operation may still be running in Arcane.

### Security

- `deploy_project` and `redeploy_project` refuse the field `build`.
- `update_project` refuses `removeOverride` and an empty `overrideContent`, which would delete the override file without the delete mode.
- The text of a JSON error body that was cut off is no longer passed on, because its fields could not be redacted; only the HTTP status is.
- Write and delete tools refuse path values that name another fixed route of Arcane, such as a `containerId` of `compose`.
- The README warns about the compose tools, which are effectively root, and about the tools that make Arcane contact other hosts.
- `golang.org/x/sys` is updated to v0.44.0 (GO-2026-5024, Windows only, not called by this code).

## [0.1.0] - 2026-12-23

### Added

- MCP server (Streamable HTTP, stateless) for the Arcane manager API v3.4.2, with tools generated from the live OpenAPI spec.
- Read-only default (GET only), allowlist and denylist policy with built-in default denials, optional JSON policy file.
- Secrets only as files (`ARCANE_API_KEY_FILE`, `ARCANE_MCP_TOKEN_FILE`); plain variables stop the start with exit 2.
- Bearer token protection with constant-time comparison, rotation by several tokens.
- Strict path parameter validation, no redirects, call timeout, concurrency limit, response size limits.
- Container log download as text (last bytes, with a truncation marker).
- Redaction of answers and errors.
- Distroless nonroot image with built-in health check; CI with tests, fuzzers, lint, CodeQL, container tests and an integration test against a real manager.

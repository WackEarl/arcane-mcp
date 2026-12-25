# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic versioning.

## [Unreleased]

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

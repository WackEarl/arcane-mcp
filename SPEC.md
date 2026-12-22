# arcane-mcp: Festlegungen (v1)

Diese Datei hält fest, was bewusst so entschieden ist. Die Quelle der Wahrheit für Namen und Voreinstellungen ist der Code (`internal/policy`, `internal/config`); die Golden-Dateien unter `testdata/` zeigen die resultierenden Tools.

## Quelle der Tools

- Gelesen wird `<ARCANE_URL>/api/openapi.json` (OpenAPI 3.1.0). **Der Endpunkt ist öffentlich, er braucht keinen Schlüssel** (Arcane `SpecRoutes`, `EndpointAccessPublic`; in CI gegen den echten Manager v3.4.2 bestätigt). arcane-mcp holt die Spec zuerst ohne Schlüssel und schickt ihn nur nach 401/403.
- Fixture: `testdata/openapi-v3.4.2.json.gz`, JSON-sha256 `22ac5dbf763217acde913ccff22db8fbcb7903aa7818b42a13295294f22f043e`. Herkunft: Artefakt `live.json` des CI-Laufs 51087248064, aufgenommen von einem echten Manager `ghcr.io/getarcaneapp/manager:v3.4.2` (Digest `sha256:1456af39f66f051633a6d8fd1cbab8f8650464ebb2aff14137270604fc1c5e0c`). Die CLI-Variante (`./arcane openapi`) unterscheidet sich nur in `servers[0].url` (`http://localhost:/api`).
- `servers[0].url` der echten Spec ist `<ARCANE_APP_URL>/api`; arcane-mcp verwendet `ARCANE_URL` + `/api` und ignoriert den Server-Eintrag.
- Tool-Name = `operationId` in snake_case (höchstens 64 Zeichen, sonst gekürzt mit Hash). Kollisionen sind ein Startfehler (Exit 2).
- `$ref` werden eingebettet aufgelöst (Tiefe höchstens 8, Zyklen werden zu `{}`).
- Operationen mit nicht-JSON-Request-Body (Multipart, Octet-Stream) werden übersprungen.

## Standard-Policy v1

Reihenfolge: Modus, harte Ausschlüsse, Standard-Sperren, Allowlist, Denylist (Deny gewinnt). `unsafe_allow` hebt nur Standard-Sperren auf und zählt dann auch als Allow.

- **Modus read-only** lässt nur `GET` zu. Abweichung von der Ticket-Formulierung: `HEAD` ist weggelassen, damit Kriterium 02 (kein Nicht-GET) auf 0 kommt; HEAD-Operationen haben keinen Body.
- **Harte Ausschlüsse:** Operationen mit `text/event-stream`; Pfadsegmente `ws`, `websocket`, `stream`, `attach`, `exec`, `shell`, `terminal`, `console`.
- **Allow-Tags:** Containers, Projects, Images, Volumes, Networks, Environments, Events, System, Image Updates, Vulnerabilities, Activities, Health, Version.
- **Standard-Sperren (Tags):** Users, Roles, API Keys, Auth, OIDC, Passkeys, MFA, Settings, System Backups, S3 Destinations, Federated Credentials, Variables, Container Registries, Notifications, Webhooks, Customize, Mobile Push, Uploads, Builds, Project Workspace, Volume Workspace, Volume Backup, Application Images, Swarm, GitOps Syncs, Templates, Diagnostics, JobSchedules. **Zusätzlich** nach Prüfung der echten Spec: Project Backup, Build Workspace, Enrollment, Git Repositories, Playwright.
- **Standard-Sperren (Pfadsegmente, exakter Vergleich):** secrets, secret, env, variables, files, file, archive, backup, backups, restore, credentials, keys, tokens; **zusätzlich:** mtls, deployment, pair, export (mTLS-Schlüssel, Deployment-Snippets mit Agent-Tokens, Pairing, Export von Image-Tarballs).
- Der Tag `Jobs` aus dem Ticket existiert in v3.4.2 nicht und steht nicht in der Allowlist.

Regel-Syntax: `tag:<glob>`, `tool:<glob>`, `path:<glob>`, `method:<METHOD>`, mit `&` verknüpft (UND). Globs nach `path.Match`; Tag und Tool ohne Groß-/Kleinschreibung. `path:` wird gegen den Spec-Pfad ohne Server-Präfix verglichen (z. B. `/agents/{id}/containers`). Ungültige Regel: `policy: invalid rule <regel>`, Exit 2.

## Befunde zu v3.4.2

- Pfade laufen über `/agents/{id}/...` (nicht `/environments/...`); die lokale Umgebung hat die ID `0`.
- **Log-Download:** Operation `download-container-logs`, Tool `download_container_logs`, `GET /agents/{id}/containers/{containerId}/logs/download`. Antwort: `application/octet-stream` mit `Content-Disposition`-Dateiname `*.log` (reiner Text, Docker-Stream bereits demultiplext). **Abweichung:** `octet-stream` gilt sonst als binär; mit Dateiendung `.log` oder `.txt` behandelt arcane-mcp es als Text (Ausgabe: die letzten `ARCANE_MCP_MAX_TEXT_BYTES`, davor `[truncated: showing last N of M bytes]`).
- `wait_for_environment_changes` ist ein Long-Poll: er läuft bis zum `ARCANE_MCP_CALL_TIMEOUT` und endet dann mit einem Fehler. Das ist so gewollt.
- Zugriff: persönliche API-Schlüssel erben alle Rechte des Besitzers. Darum die Pflicht zum Scoped-Key (README).
- Statischer Admin-Schlüssel für Tests: `ARCANE_ADMIN_STATIC_API_KEY` (Präfix `arc_`; `backend/internal/config/config.go`), dazu `ARCANE_ENCRYPTION_KEY` (mindestens 32 Zeichen).

## Weitere Festlegungen

- Transport: Streamable HTTP, zustandslos, JSON-Antworten (`Stateless`, `JSONResponse`), wie MCPortal es als HTTP-Client erwartet. SDK: `github.com/modelcontextprotocol/go-sdk` v1.9.1.
- Schutz: Bearer-Token per SHA-256 und `ConstantTimeCompare`; 401 mit `WWW-Authenticate: Bearer`.
- Pfadparameter: Zeichen `[A-Za-z0-9._~:@+=-]`, höchstens 256, nicht `.`/`..`; Verstoß ist ein Tool-Fehler vor jedem Request.
- Der Upstream-Client verweigert in read-only jede Methode außer GET/HEAD ein zweites Mal (Tiefenverteidigung); Redirects werden nie verfolgt.
- Schwärzung (best effort): siehe README. Inhalte von Compose-/env-Dateien, die in Projekt-Antworten stehen können, werden nur über die Namensregeln erfasst. Die Grenze ist der Scoped-Key.
- Das Golden-Update läuft mit `go test ./internal/tools -update` (nicht `./...`, weil andere Pakete das Flag nicht kennen).
- Logs: eine Zeile je Aufruf (Tool, Status, Dauer, Bytes), nie Argumente, Header, Bodies oder Geheimnisse.
- Integrationstest (`-tags integration`) und CI-Job laufen gegen den echten Manager v3.4.2.

## Bewusste Grenzen von v1

- Keine Tools mit Multipart- oder Binär-Request-Body, keine Streams.
- Die Spec wird nur beim Start gelesen.
- Keine Mehrfach-Schlüssel oder pro-Token-Rechte.

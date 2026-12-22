# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a vulnerability" (Security tab of this repository). Do not open a public issue. Expect a first answer within a few days.

## Supported versions

Only the latest release receives fixes.

## Scope and design

- Use a **scoped** Arcane API key; a personal key inherits all rights of its owner.
- Secrets are read from files only; plain variables make the service refuse to start.
- Redaction is best effort and not a security boundary.

See the README, section "Security notes", for details.

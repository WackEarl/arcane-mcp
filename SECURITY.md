# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a vulnerability" (Security tab of this repository). Do not open a public issue. Expect a first answer within a few days.

## Supported versions

Only the latest release receives fixes.

## Scope and design

- Use a **scoped** Arcane API key; a personal key inherits all rights of its owner.
- Secrets are read from files only; plain variables make the service refuse to start.
- Redaction is best effort and not a security boundary; its limits are listed in the README.
- In the modes `read-write` and `read-write-delete`, the compose tools can run arbitrary containers, which amounts to root on the Docker host; lock them behind an approval or deny them.
- `check_image_update`, `get_image_release_notes` and `search_images` make Arcane contact a registry or Docker Hub with a caller-chosen argument.

See the README, section "Security notes", for details.

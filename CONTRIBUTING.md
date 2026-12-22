# Contributing

1. One change per pull request, small commits.
2. Before pushing: `gofmt -l .` (no output), `go vet ./...`, `golangci-lint run`, `go test -race -count=1 ./...`.
3. Tool lists are pinned by `testdata/tools-*.golden`; change them deliberately with `go test ./internal/tools -update` and review the diff.
4. Never log or print secrets, headers or argument values. Do not add dependencies without a reason.
5. Do not copy code from other Arcane MCP projects.

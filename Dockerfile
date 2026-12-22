# syntax=docker/dockerfile:1
# arcane-mcp: a static Go binary on distroless, running as nonroot (65532).
# The image needs no writable directory: run it with --read-only.

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/arcane-mcp ./cmd/arcane-mcp

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.title="arcane-mcp" \
      org.opencontainers.image.description="MCP server for the Arcane manager API, generated from its OpenAPI spec" \
      org.opencontainers.image.source="https://github.com/WackEarl/arcane-mcp" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/arcane-mcp /arcane-mcp
USER 65532:65532
EXPOSE 8080
# Exec form: the image has no shell. Docker managers such as Dockerman do not
# set --health-cmd, so the check has to live in the image.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s CMD ["/arcane-mcp","healthcheck"]
ENTRYPOINT ["/arcane-mcp"]
CMD ["serve"]

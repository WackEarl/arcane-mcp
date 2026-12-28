// Package app wires the parts of arcane-mcp together: configuration, policy,
// spec, tool table, Arcane client and MCP server. cmd/arcane-mcp and the
// integration test both start the service through it.
package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/config"
	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/server"
	"github.com/WackEarl/arcane-mcp/internal/tools"
	"github.com/WackEarl/arcane-mcp/internal/upstream"
)

// Exit codes of the service commands.
const (
	ExitOK      = 0
	ExitFailure = 1
	ExitUsage   = 2
)

// expectedArcaneVersion is the Arcane release the policy was written for. A
// different version only produces a warning.
const expectedArcaneVersion = "3.4.2"

// Serve starts the MCP server and blocks until ctx is canceled. version is
// the program version. ready, if not nil, is called with the listen address once the server accepts.
func Serve(ctx context.Context, env config.Env, version string, stderr io.Writer, ready func(addr string)) int {
	cfg, err := config.Load(env)
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp:", err)
		return ExitUsage
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))

	pol, err := loadPolicy(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp:", err)
		return ExitUsage
	}
	doc, err := loadSpec(ctx, cfg, log)
	if err != nil {
		log.ErrorContext(ctx, "cannot load the OpenAPI spec", "error", err)
		return ExitFailure
	}
	if doc.Version != expectedArcaneVersion {
		log.WarnContext(ctx, "the Arcane version differs from the one the default policy was written for",
			"arcane_version", doc.Version, "expected", expectedArcaneVersion)
	}
	table, err := tools.Build(doc, pol)
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp:", err)
		return ExitUsage
	}
	log.InfoContext(ctx, "spec loaded", "arcane_version", doc.Version,
		"operations", len(doc.Operations), "tools", table.Len(), "mode", string(cfg.Mode), "exec", cfg.Exec)

	secrets := []string{cfg.APIKey.Reveal()}
	tokens := make([]string, 0, len(cfg.Tokens))
	for _, t := range cfg.Tokens {
		tokens = append(tokens, t.Reveal())
		secrets = append(secrets, t.Reveal())
	}
	client, err := upstream.New(upstreamOptions(cfg, doc.BasePath, version, redact.New(secrets, pol.RedactPatterns())))
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp:", err)
		return ExitUsage
	}
	opts := serverOptions(cfg, version)
	opts.Table, opts.Caller, opts.Tokens, opts.Logger = table, client, tokens, log
	srv, err := server.New(opts)
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp:", err)
		return ExitFailure
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		log.ErrorContext(ctx, "cannot listen", "error", err)
		return ExitFailure
	}
	log.InfoContext(ctx, "listening", "addr", ln.Addr().String())
	if ready != nil {
		ready(ln.Addr().String())
	}
	if err := srv.Serve(ctx, ln); err != nil {
		log.ErrorContext(ctx, "server stopped", "error", err)
		return ExitFailure
	}
	log.InfoContext(ctx, "stopped")
	return ExitOK
}

// upstreamOptions and serverOptions hand the settings of the configuration
// to the Arcane client and the MCP server.
func upstreamOptions(cfg *config.Config, basePath, version string, redactor *redact.Redactor) upstream.Options {
	return upstream.Options{
		BaseURL: cfg.URL, Prefix: upstream.Prefix(basePath), APIKey: cfg.APIKey.Reveal(),
		Mode: cfg.Mode, Exec: cfg.Exec, CAPEM: cfg.CAPEM, CallTimeout: cfg.CallTimeout, WriteTimeout: cfg.WriteTimeout,
		MaxJSONBytes: cfg.MaxJSONBytes, MaxTextBytes: cfg.MaxTextBytes, MaxInflight: cfg.MaxInflight,
		Version: version, Redactor: redactor,
	}
}

func serverOptions(cfg *config.Config, version string) server.Options {
	return server.Options{
		Mode: cfg.Mode, Version: version,
		CallTimeout: cfg.CallTimeout, WriteCallTimeout: cfg.WriteTimeout,
	}
}

func loadPolicy(cfg *config.Config) (*policy.Policy, error) {
	var file policy.File
	if cfg.PolicyFile != "" {
		var err error
		if file, err = policy.LoadFile(cfg.PolicyFile); err != nil {
			return nil, err
		}
	}
	pol, err := policy.New(cfg.Mode, file)
	if err != nil || !cfg.Exec {
		return pol, err
	}
	return pol.WithExec()
}

// loadSpec reads the spec from the configured file or fetches it from the
// manager.
func loadSpec(ctx context.Context, cfg *config.Config, log *slog.Logger) (*openapi.Document, error) {
	if cfg.SpecFile != "" {
		doc, err := openapi.LoadFile(cfg.SpecFile)
		if err != nil {
			return nil, fmt.Errorf("spec file: %w", err)
		}
		return doc, nil
	}
	doc, usedKey, err := upstream.FetchSpec(ctx, upstream.SpecSource{
		BaseURL: cfg.URL, APIKey: cfg.APIKey.Reveal(), CAPEM: cfg.CAPEM,
		Wait: cfg.SpecWait, MinBackoff: time.Second, MaxBackoff: 10 * time.Second,
		OnRetry: func(reason string, next time.Duration) {
			log.WarnContext(ctx, "waiting for the Arcane spec", "reason", reason, "retry_in", next.String())
		},
	})
	if err != nil {
		return nil, err
	}
	log.InfoContext(ctx, "spec fetched from the manager", "api_key_needed", usedKey)
	return doc, nil
}

// Healthcheck asks the local server's /healthz; it is the HEALTHCHECK of
// the container image.
func Healthcheck(ctx context.Context, env config.Env, stderr io.Writer) int {
	listen := ":8080"
	if v, ok := env.Lookup("ARCANE_MCP_LISTEN"); ok && strings.TrimSpace(v) != "" {
		listen = strings.TrimSpace(v)
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp: ARCANE_MCP_LISTEN must be host:port or :port")
		return ExitFailure
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/healthz", nil)
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp: healthcheck:", err)
		return ExitFailure
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintln(stderr, "arcane-mcp: healthcheck failed")
		return ExitFailure
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "arcane-mcp: healthcheck: HTTP %d\n", resp.StatusCode)
		return ExitFailure
	}
	return ExitOK
}

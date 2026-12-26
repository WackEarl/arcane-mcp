// Package server exposes the tool table as an MCP server over Streamable
// HTTP: Bearer authentication, the health endpoint, logging and shutdown.
package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/tools"
	"github.com/WackEarl/arcane-mcp/internal/upstream"
)

const (
	// MaxRequestBytes bounds the body of every request.
	MaxRequestBytes = 1 << 20

	shutdownTimeout = 10 * time.Second
)

// Caller runs the operation of a tool. *upstream.Client implements it.
type Caller interface {
	Call(ctx context.Context, tool tools.Tool, args map[string]any) (string, error)
}

// Options configure a Server.
type Options struct {
	Table  *tools.Table
	Caller Caller
	// Tokens are the accepted Bearer tokens (at least one).
	Tokens  []string
	Mode    policy.Mode
	Version string
	// CallTimeout is the limit of one read call, WriteCallTimeout that of a
	// writing or deleting one; the write timeout of the HTTP server is the
	// longer of both plus ten seconds.
	CallTimeout      time.Duration
	WriteCallTimeout time.Duration
	// ReadTimeout bounds reading a request; zero means 30 seconds.
	ReadTimeout time.Duration
	Logger      *slog.Logger
}

// Server is the MCP HTTP server.
type Server struct {
	opts   Options
	mcp    *mcp.Server
	hashes [][sha256.Size]byte
	log    *slog.Logger
}

// New builds the MCP server and registers every tool of the table.
func New(opts Options) (*Server, error) {
	if len(opts.Tokens) == 0 {
		return nil, errors.New("server: no Bearer token")
	}
	if opts.Table == nil || opts.Caller == nil || opts.Logger == nil {
		return nil, errors.New("server: table, caller and logger are required")
	}
	s := &Server{opts: opts, log: opts.Logger}
	for _, tok := range opts.Tokens {
		s.hashes = append(s.hashes, sha256.Sum256([]byte(tok)))
	}
	s.mcp = mcp.NewServer(&mcp.Implementation{Name: "arcane-mcp", Version: opts.Version},
		&mcp.ServerOptions{Logger: opts.Logger})
	for _, tool := range opts.Table.All() {
		s.mcp.AddTool(mcpTool(tool), s.toolHandler(tool))
	}
	return s, nil
}

func mcpTool(t tools.Tool) *mcp.Tool {
	no := false
	destructive := t.Destructive
	return &mcp.Tool{
		Name:        t.Name,
		Description: t.Description,
		InputSchema: t.InputSchema,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    t.ReadOnly,
			DestructiveHint: &destructive,
			IdempotentHint:  t.Idempotent,
			OpenWorldHint:   &no,
		},
	}
}

func (s *Server) toolHandler(tool tools.Tool) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()
		out, err := s.call(ctx, tool, req.Params.Arguments)
		status := "ok"
		if err != nil {
			status = "error"
			out = errorText(err)
		}
		// Never the arguments, headers or bodies: only what is needed to see
		// that and how long a tool ran.
		s.log.InfoContext(ctx, "tool call", "tool", tool.Name, "status", status,
			"duration_ms", time.Since(start).Milliseconds(), "bytes", len(out))
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: out}},
			IsError: err != nil,
		}, nil
	}
}

func (s *Server) call(ctx context.Context, tool tools.Tool, raw json.RawMessage) (string, error) {
	args := map[string]any{}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &args); err != nil {
			return "", &upstream.ArgError{Msg: "arguments must be a JSON object"}
		}
	}
	return s.opts.Caller.Call(ctx, tool, args)
}

// errorText is what the client sees of a failed call. Only the error types
// of the upstream package carry messages that are safe to show.
func errorText(err error) string {
	if ae, ok := errors.AsType[*upstream.ArgError](err); ok {
		return ae.Msg
	}
	if ce, ok := errors.AsType[*upstream.CallError](err); ok {
		return ce.Msg
	}
	return "internal error"
}

// Handler returns the HTTP handler: POST/GET/DELETE /mcp behind the Bearer
// check, and GET /healthz without authentication.
func (s *Server) Handler() http.Handler {
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp },
		&mcp.StreamableHTTPOptions{
			// MCPortal's own client talks to its upstream servers the same
			// way: one request per call, no session, plain JSON answers.
			Stateless:           true,
			JSONResponse:        true,
			MaxRequestBodyBytes: MaxRequestBytes,
			Logger:              s.log,
		})
	mux := http.NewServeMux()
	mux.Handle("/mcp", s.bearer(limitBody(mcpHandler)))
	mux.HandleFunc("GET /healthz", s.healthz)
	return mux
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"status":"ok","tools":%d,"mode":%q}`, s.opts.Table.Len(), s.opts.Mode)
}

// bearer admits requests with one of the configured tokens. It compares the
// SHA-256 of the values in constant time, so neither the content nor the
// length of a token shows in the timing, and it checks every token.
func (s *Server) bearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r.Header.Get("Authorization")) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorized(header string) bool {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	got := sha256.Sum256([]byte(token))
	match := 0
	for _, want := range s.hashes {
		match |= subtle.ConstantTimeCompare(got[:], want[:])
	}
	return match == 1
}

// writeTimeout is the write timeout of the HTTP server: the longer of the two
// call timeouts and ten seconds to send the answer.
func writeTimeout(call, write time.Duration) time.Duration {
	return max(call, write) + 10*time.Second
}

// Serve serves on ln until ctx is canceled, then shuts down gracefully.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cmp.Or(s.opts.ReadTimeout, 30*time.Second),
		WriteTimeout:      writeTimeout(s.opts.CallTimeout, s.opts.WriteCallTimeout),
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case err := <-errc:
		return fmt.Errorf("server: %w", err)
	case <-ctx.Done():
	}
	// ctx is done, so the shutdown needs a context of its own.
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("server: shutdown: %w", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server: %w", err)
	}
	return nil
}
